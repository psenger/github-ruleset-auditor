"""
Tests for GitHub Ruleset Auditor

Run with: pytest tests/ -v
"""

import json
import csv
import pytest
from datetime import datetime, timezone
from unittest.mock import Mock, patch, MagicMock
import sys
import os

# Add parent directory to path so we can import the module
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from github_ruleset_auditor import GitHubRulesetAuditor, __version__


class TestVersion:
    """Test version information."""

    def test_version_exists(self):
        """Version should be defined."""
        assert __version__ is not None
        assert isinstance(__version__, str)

    def test_version_format(self):
        """Version should follow semver format."""
        parts = __version__.split(".")
        assert len(parts) == 3
        assert all(part.isdigit() for part in parts)


class TestGitHubRulesetAuditor:
    """Test the GitHubRulesetAuditor class."""

    def test_init(self):
        """Auditor should initialize with a token."""
        auditor = GitHubRulesetAuditor("test_token")
        assert auditor.token == "test_token"
        assert auditor.base_url == "https://api.github.com"
        assert "Authorization" in auditor.headers
        assert auditor.manifest == []

    def test_headers_contain_token(self):
        """Headers should contain the authorization token."""
        auditor = GitHubRulesetAuditor("my_secret_token")
        assert auditor.headers["Authorization"] == "token my_secret_token"

    @patch("requests.get")
    def test_get_authenticated_user_success(self, mock_get):
        """Should fetch and cache authenticated user."""
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"login": "testuser", "id": 12345}
        mock_get.return_value = mock_response

        auditor = GitHubRulesetAuditor("test_token")
        user = auditor.get_authenticated_user()

        assert user["login"] == "testuser"
        assert auditor.authenticated_user_id == 12345
        mock_get.assert_called_once()

    @patch("requests.get")
    def test_get_authenticated_user_caches_result(self, mock_get):
        """Should not make duplicate API calls for user info."""
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"login": "testuser", "id": 12345}
        mock_get.return_value = mock_response

        auditor = GitHubRulesetAuditor("test_token")
        auditor.get_authenticated_user()
        auditor.get_authenticated_user()  # Second call

        # Should only call API once due to caching
        assert mock_get.call_count == 1


class TestRulesetDetection:
    """Test ruleset detection logic."""

    @patch("requests.get")
    def test_get_repo_rulesets_success(self, mock_get):
        """Should return rulesets when API call succeeds."""
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = [
            {"id": 1, "name": "protection-rule"}
        ]
        mock_get.return_value = mock_response

        auditor = GitHubRulesetAuditor("test_token")
        rulesets = auditor.get_repo_rulesets("owner", "repo")

        assert len(rulesets) == 1
        assert rulesets[0]["name"] == "protection-rule"
        mock_get.assert_called_once()
        _, kwargs = mock_get.call_args
        assert kwargs.get("params") == {"includes_parents": "true"}

    @patch("requests.get")
    def test_get_repo_rulesets_404_returns_empty(self, mock_get):
        """Should return empty list when repo has no rulesets endpoint."""
        mock_response = Mock()
        mock_response.status_code = 404
        mock_get.return_value = mock_response

        auditor = GitHubRulesetAuditor("test_token")
        rulesets = auditor.get_repo_rulesets("owner", "repo")

        assert rulesets == []

    @patch("requests.get")
    def test_get_repo_rulesets_error(self, mock_get):
        """Should return error dict on API failure."""
        mock_response = Mock()
        mock_response.status_code = 500
        mock_response.text = "Internal Server Error"
        mock_get.return_value = mock_response

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.get_repo_rulesets("owner", "repo")

        assert "error" in result

    @patch.object(GitHubRulesetAuditor, "get_repo_rulesets")
    @patch.object(GitHubRulesetAuditor, "get_ruleset_details")
    def test_check_default_branch_ruleset_finds_match(self, mock_details, mock_rulesets):
        """Should detect ruleset targeting default branch."""
        mock_rulesets.return_value = [{"id": 123, "name": "main-protection"}]
        mock_details.return_value = {
            "id": 123,
            "name": "main-protection",
            "enforcement": "active",
            "conditions": {
                "ref_name": {
                    "include": ["~DEFAULT_BRANCH"]
                }
            },
            "rules": [],
            "bypass_actors": []
        }

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.check_default_branch_ruleset("owner", "repo", "main")

        assert result["has_ruleset"] is True
        assert result["ruleset_name"] == "main-protection"
        assert result["is_active"] is True
        assert result["missing_rules"] == ["deletion", "non_fast_forward", "pull_request"]
        assert result["is_fully_protected"] is False

    @patch.object(GitHubRulesetAuditor, "get_repo_rulesets")
    @patch.object(GitHubRulesetAuditor, "get_ruleset_details")
    def test_check_default_branch_ruleset_fully_protected(self, mock_details, mock_rulesets):
        """Should mark active ruleset with all required rules as fully protected."""
        mock_rulesets.return_value = [{"id": 123, "name": "main-protection"}]
        mock_details.return_value = {
            "id": 123,
            "name": "main-protection",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"]}},
            "rules": [
                {"type": "deletion"},
                {"type": "non_fast_forward"},
                {"type": "pull_request"},
            ],
            "bypass_actors": [],
        }

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.check_default_branch_ruleset("owner", "repo", "main")

        assert result["is_active"] is True
        assert result["missing_rules"] == []
        assert result["is_fully_protected"] is True

    @patch.object(GitHubRulesetAuditor, "get_repo_rulesets")
    @patch.object(GitHubRulesetAuditor, "get_ruleset_details")
    def test_check_default_branch_ruleset_evaluate_is_not_active(self, mock_details, mock_rulesets):
        """Ruleset in evaluate mode should not be marked active."""
        mock_rulesets.return_value = [{"id": 123, "name": "main-protection"}]
        mock_details.return_value = {
            "id": 123,
            "name": "main-protection",
            "enforcement": "evaluate",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"]}},
            "rules": [
                {"type": "deletion"},
                {"type": "non_fast_forward"},
                {"type": "pull_request"},
            ],
            "bypass_actors": [],
        }

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.check_default_branch_ruleset("owner", "repo", "main")

        assert result["has_ruleset"] is True
        assert result["is_active"] is False
        assert result["is_fully_protected"] is False

    @patch("requests.get")
    def test_get_legacy_branch_protection_found(self, mock_get):
        """Should detect legacy branch protection when API returns 200."""
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"enforce_admins": {"enabled": True}}
        mock_get.return_value = mock_response

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.get_legacy_branch_protection("owner", "repo", "main")

        assert result["has_legacy_protection"] is True

    @patch("requests.get")
    def test_get_legacy_branch_protection_not_found(self, mock_get):
        """Should return False when API returns 404."""
        mock_response = Mock()
        mock_response.status_code = 404
        mock_get.return_value = mock_response

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.get_legacy_branch_protection("owner", "repo", "main")

        assert result["has_legacy_protection"] is False

    @patch.object(GitHubRulesetAuditor, "get_repo_rulesets")
    def test_check_default_branch_ruleset_no_rulesets(self, mock_rulesets):
        """Should return has_ruleset=False when no rulesets exist."""
        mock_rulesets.return_value = []

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.check_default_branch_ruleset("owner", "repo", "main")

        assert result["has_ruleset"] is False


class TestRulesetCreation:
    """Test ruleset creation logic."""

    @patch("requests.post")
    def test_create_default_ruleset_success(self, mock_post):
        """Should create ruleset and return success."""
        mock_response = Mock()
        mock_response.status_code = 201
        mock_response.json.return_value = {"id": 999, "name": "default-branch-protection"}
        mock_post.return_value = mock_response

        auditor = GitHubRulesetAuditor("test_token")
        auditor.authenticated_user_id = 12345
        result = auditor.create_default_ruleset("owner", "repo")

        assert result["success"] is True
        assert result["ruleset"]["id"] == 999

    @patch("requests.post")
    def test_create_default_ruleset_failure(self, mock_post):
        """Should return error on failure."""
        mock_response = Mock()
        mock_response.status_code = 422
        mock_response.text = "Validation failed"
        mock_post.return_value = mock_response

        auditor = GitHubRulesetAuditor("test_token")
        auditor.authenticated_user_id = 12345
        result = auditor.create_default_ruleset("owner", "repo")

        assert result["success"] is False
        assert "error" in result

    @patch("requests.post")
    def test_create_default_ruleset_codeowners_and_bypass_mode(self, mock_post):
        """Should forward require_code_owner_review and bypass_mode options."""
        mock_response = Mock()
        mock_response.status_code = 201
        mock_response.json.return_value = {"id": 999}
        mock_post.return_value = mock_response

        auditor = GitHubRulesetAuditor("test_token")
        auditor.authenticated_user_id = 12345
        auditor.create_default_ruleset(
            "owner",
            "repo",
            require_code_owner_review=True,
            bypass_mode="pull_request",
        )

        _, kwargs = mock_post.call_args
        payload = kwargs["json"]
        pr_rule = next(r for r in payload["rules"] if r["type"] == "pull_request")
        assert pr_rule["parameters"]["require_code_owner_review"] is True
        assert payload["bypass_actors"][0]["bypass_mode"] == "pull_request"


class TestCodeowners:
    """Test CODEOWNERS detection, validation, and creation."""

    @patch("requests.get")
    def test_check_codeowners_valid(self, mock_get):
        """Should detect CODEOWNERS and report no validation errors."""
        found_resp = Mock(status_code=200)
        found_resp.json.return_value = {"sha": "abc123"}
        errors_resp = Mock(status_code=200)
        errors_resp.json.return_value = {"errors": []}
        mock_get.side_effect = [found_resp, errors_resp]

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.check_codeowners("owner", "repo")

        assert result["has_codeowners"] is True
        assert result["codeowners_path"] == ".github/CODEOWNERS"
        assert result["codeowners_errors"] == []
        assert result["sha"] == "abc123"

    @patch("requests.get")
    def test_check_codeowners_with_errors(self, mock_get):
        """Should return validation errors when reported by GitHub."""
        not_found = Mock(status_code=404)
        found_resp = Mock(status_code=200)
        found_resp.json.return_value = {"sha": "def456"}
        errors_resp = Mock(status_code=200)
        errors_resp.json.return_value = {"errors": [{"message": "Unknown owner"}]}
        mock_get.side_effect = [not_found, found_resp, errors_resp]

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.check_codeowners("owner", "repo")

        assert result["has_codeowners"] is True
        assert result["codeowners_path"] == "CODEOWNERS"
        assert len(result["codeowners_errors"]) == 1

    @patch("requests.get")
    def test_check_codeowners_missing(self, mock_get):
        """Should return False when none of the standard paths exist."""
        mock_get.return_value = Mock(status_code=404)

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.check_codeowners("owner", "repo")

        assert result["has_codeowners"] is False
        assert result["codeowners_path"] is None

    def test_build_codeowners_content(self):
        """Should format default owner and optional path rules."""
        content = GitHubRulesetAuditor.build_codeowners_content(
            "@octocat",
            [("/src/", "@org/devs"), ("/docs/", "@octocat")],
        )
        assert "* @octocat\n" in content
        assert "/src/ @org/devs\n" in content
        assert "/docs/ @octocat\n" in content

    def test_build_codeowners_content_requires_owner(self):
        """Should raise ValueError when default owners are empty."""
        with pytest.raises(ValueError):
            GitHubRulesetAuditor.build_codeowners_content("   ")

    @patch("requests.put")
    def test_create_or_update_codeowners_direct(self, mock_put):
        """Should commit CODEOWNERS directly to default branch."""
        put_resp = Mock(status_code=201)
        put_resp.json.return_value = {"content": {"path": ".github/CODEOWNERS"}}
        mock_put.return_value = put_resp

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.create_or_update_codeowners(
            "owner", "repo", "* @owner\n", default_branch="main"
        )

        assert result["success"] is True
        assert result["mode"] == "direct"
        _, kwargs = mock_put.call_args
        assert kwargs["json"]["branch"] == "main"

    @patch("requests.post")
    @patch("requests.put")
    @patch("requests.get")
    def test_create_or_update_codeowners_pr(self, mock_get, mock_put, mock_post):
        """Should create a branch, commit CODEOWNERS, and open a PR."""
        ref_resp = Mock(status_code=200)
        ref_resp.json.return_value = {"object": {"sha": "base_sha_123"}}
        mock_get.return_value = ref_resp

        create_branch_resp = Mock(status_code=201)
        pr_resp = Mock(status_code=201)
        pr_resp.json.return_value = {"html_url": "https://github.com/owner/repo/pull/1"}
        mock_post.side_effect = [create_branch_resp, pr_resp]

        put_resp = Mock(status_code=201)
        put_resp.json.return_value = {"content": {"path": ".github/CODEOWNERS"}}
        mock_put.return_value = put_resp

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.create_or_update_codeowners(
            "owner", "repo", "* @owner\n", default_branch="main", create_pr=True
        )

        assert result["success"] is True
        assert result["mode"] == "pr"
        assert result["pr_url"] == "https://github.com/owner/repo/pull/1"


class TestBranchLifecycle:
    """Test delete_branch_on_merge and stale branch detection."""

    @patch("requests.get")
    def test_check_delete_branch_on_merge_from_repo_data(self, mock_get):
        """Should reuse delete_branch_on_merge from repo_data without extra API call."""
        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.check_delete_branch_on_merge(
            "owner", "repo", repo_data={"delete_branch_on_merge": False}
        )
        assert result == {"delete_branch_on_merge": False, "error": None}
        mock_get.assert_not_called()

    @patch("requests.get")
    def test_check_delete_branch_on_merge_fetches_when_missing(self, mock_get):
        """Should fetch GET /repos/{owner}/{repo} when field is absent from repo_data."""
        mock_resp = Mock(status_code=200)
        mock_resp.json.return_value = {"delete_branch_on_merge": True}
        mock_get.return_value = mock_resp

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.check_delete_branch_on_merge("owner", "repo", repo_data={})

        assert result == {"delete_branch_on_merge": True, "error": None}
        mock_get.assert_called_once()

    @patch("requests.patch")
    def test_enable_delete_branch_on_merge_success(self, mock_patch):
        """Should PATCH repo settings to enable delete_branch_on_merge."""
        mock_resp = Mock(status_code=200)
        mock_resp.json.return_value = {"delete_branch_on_merge": True}
        mock_patch.return_value = mock_resp

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.enable_delete_branch_on_merge("owner", "repo")

        assert result == {"success": True, "delete_branch_on_merge": True}
        _, kwargs = mock_patch.call_args
        assert kwargs["json"] == {"delete_branch_on_merge": True}

    @patch("requests.patch")
    def test_enable_delete_branch_on_merge_failure(self, mock_patch):
        """Should return failure details when PATCH fails."""
        mock_resp = Mock(status_code=403, text="Forbidden")
        mock_patch.return_value = mock_resp

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.enable_delete_branch_on_merge("owner", "repo")

        assert result["success"] is False
        assert "403" in result["error"]

    @patch("requests.get")
    def test_get_repo_branches_paginates(self, mock_get):
        """Should paginate until fewer than 100 branches are returned."""
        page1 = Mock(status_code=200)
        page1.json.return_value = [{"name": f"b-{i}"} for i in range(100)]
        page2 = Mock(status_code=200)
        page2.json.return_value = [{"name": "b-100"}]
        mock_get.side_effect = [page1, page2]

        auditor = GitHubRulesetAuditor("test_token")
        branches = auditor.get_repo_branches("owner", "repo")

        assert len(branches) == 101
        assert mock_get.call_count == 2

    @patch.object(GitHubRulesetAuditor, "get_commit_date")
    @patch.object(GitHubRulesetAuditor, "get_repo_branches")
    def test_check_stale_branches_filters_and_sorts(self, mock_branches, mock_commit_date):
        """Should skip default/ignored branches, filter by age, and sort oldest first."""
        mock_branches.return_value = [
            {"name": "main", "commit": {"sha": "s1"}, "protected": True},
            {"name": "develop", "commit": {"sha": "s2"}, "protected": True},
            {"name": "release/v1", "commit": {"sha": "s3"}, "protected": True},
            {"name": "feature/fresh", "commit": {"sha": "s4"}, "protected": False},
            {"name": "feature/old-95", "commit": {"sha": "s5"}, "protected": False},
            {"name": "feature/older-150", "commit": {"sha": "s6"}, "protected": False},
        ]
        dates = {
            "s4": "2026-12-20T00:00:00Z",
            "s5": "2026-09-28T00:00:00Z",
            "s6": "2026-08-04T00:00:00Z",
        }
        mock_commit_date.side_effect = lambda o, r, sha: dates.get(sha)

        now = datetime(2027, 1, 1, tzinfo=timezone.utc)
        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.check_stale_branches(
            "owner",
            "repo",
            default_branch="main",
            stale_days=90,
            ignore_patterns=["develop", "release/*"],
            now=now,
        )

        assert result["error"] is None
        assert result["stale_branch_count"] == 2
        assert [b["name"] for b in result["stale_branches"]] == [
            "feature/older-150",
            "feature/old-95",
        ]
        assert result["stale_branches"][0]["days_since_last_commit"] == 150
        assert result["stale_branches"][1]["days_since_last_commit"] == 95

    @patch.object(GitHubRulesetAuditor, "get_repo_branches")
    def test_check_stale_branches_api_error(self, mock_branches):
        """Should return error metadata when branch listing fails."""
        mock_branches.return_value = {"error": "500: Internal Server Error"}

        auditor = GitHubRulesetAuditor("test_token")
        result = auditor.check_stale_branches("owner", "repo", "main")

        assert result["stale_branch_count"] is None
        assert result["stale_branches"] == []
        assert "500" in result["error"]

    def test_save_manifest_includes_branch_lifecycle_fields(self, tmp_path):
        """Should persist delete_branch_on_merge and stale branch fields in JSON and CSV."""
        auditor = GitHubRulesetAuditor("test_token")
        auditor.authenticated_user = {"login": "testuser"}
        auditor.authenticated_user_id = 123
        auditor.manifest = [
            {
                "repo_name": "demo",
                "full_name": "testuser/demo",
                "default_branch": "main",
                "html_url": "https://github.com/testuser/demo",
                "has_ruleset": True,
                "ruleset_name": "default-branch-protection",
                "enforcement": "active",
                "is_active": True,
                "missing_rules": [],
                "has_legacy_protection": False,
                "has_codeowners": True,
                "codeowners_path": ".github/CODEOWNERS",
                "codeowners_errors": [],
                "delete_branch_on_merge": False,
                "stale_branch_days": 90,
                "stale_branch_count": 2,
                "stale_branches": [
                    {"name": "old-a", "days_since_last_commit": 120},
                    {"name": "old-b", "days_since_last_commit": 95},
                ],
                "action_taken": None,
                "error": None,
            }
        ]

        json_path, csv_path = auditor.save_manifest(str(tmp_path))

        with open(json_path) as f:
            data = json.load(f)
        assert data["delete_branch_on_merge_enabled"] == 0
        assert data["delete_branch_on_merge_disabled"] == 1
        assert data["total_stale_branches"] == 2
        assert data["repositories"][0]["delete_branch_on_merge"] is False
        assert data["repositories"][0]["stale_branch_count"] == 2

        with open(csv_path, newline="") as f:
            rows = list(csv.DictReader(f))
        assert len(rows) == 1
        assert rows[0]["delete_branch_on_merge"] == "False"
        assert rows[0]["stale_branch_count"] == "2"
        assert rows[0]["stale_branches"] == "old-a;old-b"


class TestCSVParsing:
    """Test CSV manifest parsing."""

    def test_parse_csv_row_yes(self):
        """Should correctly identify YES rows."""
        row = {
            "full_name": "owner/repo",
            "default_branch": "main",
            "has_ruleset": "False",
            "apply_protection": "YES"
        }
        # Test the logic that would be in apply_from_csv
        should_apply = row.get("apply_protection", "").strip().upper() == "YES"
        assert should_apply is True

    def test_parse_csv_row_no(self):
        """Should correctly identify NO rows."""
        row = {
            "full_name": "owner/repo",
            "default_branch": "main",
            "has_ruleset": "False",
            "apply_protection": "NO"
        }
        should_apply = row.get("apply_protection", "").strip().upper() == "YES"
        assert should_apply is False

    def test_parse_csv_row_case_insensitive(self):
        """YES should be case-insensitive."""
        for value in ["yes", "Yes", "YES", "  yes  ", "  YES  "]:
            row = {"apply_protection": value}
            should_apply = row.get("apply_protection", "").strip().upper() == "YES"
            assert should_apply is True, f"Failed for value: {value!r}"


class TestRepoFiltering:
    """Test repository filtering logic."""

    def test_should_skip_archived_repos(self):
        """Archived repos should be skipped."""
        repo = {"archived": True, "fork": False}
        should_skip = repo.get("archived") or repo.get("fork")
        assert should_skip is True

    def test_should_skip_forked_repos(self):
        """Forked repos should be skipped."""
        repo = {"archived": False, "fork": True}
        should_skip = repo.get("archived") or repo.get("fork")
        assert should_skip is True

    def test_should_not_skip_normal_repos(self):
        """Normal repos should not be skipped."""
        repo = {"archived": False, "fork": False}
        should_skip = repo.get("archived") or repo.get("fork")
        assert should_skip is False


# Integration test placeholder - mocked so tests run offline without real tokens
class TestIntegration:
    """Authentication flow tests (mocked for offline reliability)."""

    @patch("requests.get")
    def test_can_authenticate(self, mock_get):
        """Should authenticate without requiring real credentials or network access."""
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"login": "mockuser", "id": 42}
        mock_get.return_value = mock_response

        auditor = GitHubRulesetAuditor("fake_test_token")
        user = auditor.get_authenticated_user()
        assert "login" in user
        assert "id" in user
        assert user["login"] == "mockuser"
        assert user["id"] == 42
        mock_get.assert_called_once()


class TestCoreCoverage:
    """Comprehensive unit tests for API helpers, orchestration, and CLI."""

    @patch("requests.get")
    def test_get_authenticated_user_error_exits(self, mock_get):
        mock_get.return_value = Mock(status_code=401, text="Unauthorized")
        auditor = GitHubRulesetAuditor("bad")
        with pytest.raises(SystemExit):
            auditor.get_authenticated_user()

    @patch("requests.get")
    def test_get_repos_filters_visibility_and_paginates(self, mock_get):
        page1 = Mock(status_code=200)
        page1.json.return_value = [
            {"name": "pub", "private": False, "archived": False, "fork": False},
            {"name": "priv", "private": True, "archived": False, "fork": False},
            {"name": "arch", "private": False, "archived": True, "fork": False},
            {"name": "frk", "private": False, "archived": False, "fork": True},
        ]
        page2 = Mock(status_code=200)
        page2.json.return_value = []
        mock_get.side_effect = [page1, page2]

        auditor = GitHubRulesetAuditor("tok")
        assert [r["name"] for r in auditor.get_repos(username="u", visibility="public")] == ["pub"]

        mock_get.side_effect = [page1, page2]
        assert [r["name"] for r in auditor.get_repos(org="o", visibility="private")] == ["priv"]

        mock_get.side_effect = [page1, page2]
        assert [r["name"] for r in auditor.get_repos(username="u", visibility="all")] == ["pub", "priv"]

    @patch("requests.get")
    def test_get_repos_api_error_exits(self, mock_get):
        mock_get.return_value = Mock(status_code=500, text="boom")
        auditor = GitHubRulesetAuditor("tok")
        with pytest.raises(SystemExit):
            auditor.get_repos(username="u")

    @patch("requests.get")
    def test_get_legacy_branch_protection_error(self, mock_get):
        mock_get.return_value = Mock(status_code=403, text="forbidden")
        res = GitHubRulesetAuditor("tok").get_legacy_branch_protection("o", "r", "main")
        assert res["has_legacy_protection"] is None
        assert "403" in res["error"]

    @patch("requests.get")
    def test_check_codeowners_api_error(self, mock_get):
        mock_get.return_value = Mock(status_code=500, text="err")
        res = GitHubRulesetAuditor("tok").check_codeowners("o", "r")
        assert res["has_codeowners"] is None
        assert "500" in res["error"]

    @patch("requests.get")
    @patch("requests.post")
    @patch("requests.put")
    def test_create_or_update_codeowners_error_paths(self, mock_put, mock_post, mock_get):
        auditor = GitHubRulesetAuditor("tok")

        mock_get.return_value = Mock(status_code=404, text="no ref")
        assert not auditor.create_or_update_codeowners("o", "r", "* @o\n", create_pr=True)["success"]

        mock_get.return_value = Mock(status_code=200)
        mock_get.return_value.json.return_value = {"object": {"sha": "abc"}}
        mock_post.return_value = Mock(status_code=422, text="exists")
        assert not auditor.create_or_update_codeowners("o", "r", "* @o\n", create_pr=True)["success"]

        mock_put.return_value = Mock(status_code=403, text="denied")
        assert not auditor.create_or_update_codeowners("o", "r", "* @o\n", existing_sha="old")["success"]

        mock_put.return_value = Mock(status_code=201)
        mock_put.return_value.json.return_value = {"content": {}}
        mock_post.side_effect = [Mock(status_code=201), Mock(status_code=422, text="pr fail")]
        assert not auditor.create_or_update_codeowners("o", "r", "* @o\n", create_pr=True)["success"]

    @patch("builtins.input")
    def test_prompt_setup_codeowners_skip_and_dry_run(self, mock_input):
        auditor = GitHubRulesetAuditor("tok")
        mock_input.side_effect = ["", "", "n"]
        assert auditor.prompt_setup_codeowners("o", "r", "main")["skipped"] is True

        mock_input.side_effect = ["@team", "/src/", "@devs", "", "y", "p"]
        res = auditor.prompt_setup_codeowners("o", "r", "main", dry_run=True)
        assert res["success"] is True and res["dry_run"] is True and res["mode"] == "pr"

        mock_input.side_effect = ["", "", "y", "d"]
        with patch.object(auditor, "create_or_update_codeowners", return_value={"success": True}) as mock_co:
            assert auditor.prompt_setup_codeowners("o", "r", "main", dry_run=False)["success"] is True
            mock_co.assert_called_once()

    @patch("requests.get")
    def test_get_ruleset_details_success_and_error(self, mock_get):
        auditor = GitHubRulesetAuditor("tok")
        ok = Mock(status_code=200)
        ok.json.return_value = {"id": 1}
        mock_get.return_value = ok
        assert auditor.get_ruleset_details("o", "r", 1) == {"id": 1}

        mock_get.return_value = Mock(status_code=500, text="boom")
        assert "error" in auditor.get_ruleset_details("o", "r", 1)

    @patch.object(GitHubRulesetAuditor, "get_ruleset_details")
    @patch.object(GitHubRulesetAuditor, "get_repo_rulesets")
    def test_check_default_branch_ruleset_edge_cases(self, mock_list, mock_details):
        auditor = GitHubRulesetAuditor("tok")
        mock_list.return_value = {"error": "500: fail"}
        assert auditor.check_default_branch_ruleset("o", "r", "main")["has_ruleset"] is None

        mock_list.return_value = [{"name": "no-id"}, {"id": 2}]
        mock_details.return_value = {"error": "404"}
        assert auditor.check_default_branch_ruleset("o", "r", "main")["has_ruleset"] is False

    @patch("requests.post")
    def test_create_default_ruleset_org_bypass(self, mock_post):
        mock_post.return_value = Mock(status_code=200)
        mock_post.return_value.json.return_value = {"id": 1}
        auditor = GitHubRulesetAuditor("tok")
        auditor.authenticated_user_id = 77
        assert auditor.create_default_ruleset("org", "repo", is_org=True)["success"] is True
        actor = mock_post.call_args[1]["json"]["bypass_actors"][0]
        assert actor["actor_type"] == "User" and actor["actor_id"] == 77

    @patch("requests.get")
    def test_branch_and_commit_helpers_error_and_empty_paths(self, mock_get):
        auditor = GitHubRulesetAuditor("tok")
        mock_get.return_value = Mock(status_code=404, text="nope")
        assert auditor.check_delete_branch_on_merge("o", "r")["delete_branch_on_merge"] is None
        assert "error" in auditor.get_repo_branches("o", "r")
        assert auditor.get_commit_date("o", "r", "sha") is None

        empty_page = Mock(status_code=200)
        empty_page.json.return_value = []
        mock_get.return_value = empty_page
        assert auditor.get_repo_branches("o", "r") == []

        commit_ok = Mock(status_code=200)
        commit_ok.json.return_value = {"commit": {"author": {"date": "2026-01-01T00:00:00Z"}}}
        mock_get.return_value = commit_ok
        assert auditor.get_commit_date("o", "r", "sha") == "2026-01-01T00:00:00Z"

    @patch.object(GitHubRulesetAuditor, "get_commit_date", return_value=None)
    @patch.object(GitHubRulesetAuditor, "get_repo_branches")
    def test_check_stale_branches_skips_missing_metadata(self, mock_branches, _mock_date):
        mock_branches.return_value = [
            {"name": "", "commit": {"sha": "s1"}},
            {"name": "no-sha", "commit": {}},
            {"name": "no-date", "commit": {"sha": "s2"}},
        ]
        res = GitHubRulesetAuditor("tok").check_stale_branches("o", "r", "main")
        assert res["stale_branch_count"] == 0

    @patch.object(GitHubRulesetAuditor, "check_actions_workflow_permissions", return_value={"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False, "error": None})
    @patch.object(GitHubRulesetAuditor, "check_ci_status_check_parity", return_value={"has_workflows": False, "observed_check_runs": [], "unrequired_ci_jobs": [], "missing_ci_contexts": [], "mismatched_integration_ids": [], "error": None})
    @patch.object(GitHubRulesetAuditor, "check_dependabot_alerts", return_value={"dependabot_alerts": True, "error": None})
    @patch.object(GitHubRulesetAuditor, "check_security_and_analysis", return_value={"secret_scanning": True, "secret_scanning_push_protection": True, "dependabot_security_updates": False, "error": None})
    @patch.object(GitHubRulesetAuditor, "check_security_md", return_value={"has_security_md": True, "security_md_path": "SECURITY.md", "error": None})
    @patch.object(GitHubRulesetAuditor, "create_tag_ruleset", return_value={"success": True})
    @patch.object(GitHubRulesetAuditor, "check_tag_protection_ruleset", return_value={"has_tag_ruleset": False})
    @patch.object(GitHubRulesetAuditor, "enable_delete_branch_on_merge")
    @patch.object(GitHubRulesetAuditor, "create_default_ruleset")
    @patch.object(GitHubRulesetAuditor, "prompt_setup_codeowners")
    @patch.object(GitHubRulesetAuditor, "check_stale_branches")
    @patch.object(GitHubRulesetAuditor, "check_delete_branch_on_merge")
    @patch.object(GitHubRulesetAuditor, "check_codeowners")
    @patch.object(GitHubRulesetAuditor, "get_legacy_branch_protection")
    @patch.object(GitHubRulesetAuditor, "check_default_branch_ruleset")
    @patch.object(GitHubRulesetAuditor, "get_repos")
    @patch.object(GitHubRulesetAuditor, "get_authenticated_user")
    def test_process_repos_all_branches_and_summary(
        self, mock_user, mock_repos, mock_ruleset, mock_legacy, mock_co,
        mock_dom, mock_stale, mock_prompt_co, mock_create, mock_enable_dom,
        _m_tag_check, _m_tag_create, _m_sec_md, _m_sec_analysis, _m_dep_alerts, _m_ci_parity, _m_actions,
    ):
        mock_user.return_value = {"login": "me", "id": 1}
        mock_repos.return_value = [
            {"name": "r1", "full_name": "me/r1", "default_branch": "main", "html_url": "u1"},
            {"name": "r2", "full_name": "me/r2", "default_branch": "main", "html_url": "u2"},
            {"name": "r3", "full_name": "me/r3", "default_branch": "main", "html_url": "u3"},
            {"name": "r4", "full_name": "me/r4", "default_branch": "main", "html_url": "u4"},
            {"name": "r5", "full_name": "me/r5", "default_branch": "main", "html_url": "u5"},
        ]
        mock_ruleset.side_effect = [
            {"has_ruleset": False},
            {"has_ruleset": True, "ruleset_name": "full", "enforcement": "active", "is_active": True, "missing_rules": [], "is_fully_protected": True, "bypass_actors": []},
            {"has_ruleset": True, "ruleset_name": "inc", "enforcement": "evaluate", "is_active": False, "missing_rules": ["deletion"], "is_fully_protected": False, "bypass_actors": []},
            {"has_ruleset": None, "error": "api err"},
            {"has_ruleset": False},
        ]
        mock_legacy.side_effect = [
            {"has_legacy_protection": False},
            {"has_legacy_protection": False},
            {"has_legacy_protection": False},
            {"has_legacy_protection": False},
            {"has_legacy_protection": True},
        ]
        mock_co.side_effect = [
            {"has_codeowners": False, "codeowners_errors": []},
            {"has_codeowners": True, "codeowners_path": ".github/CODEOWNERS", "codeowners_errors": []},  # re-check r1
            {"has_codeowners": True, "codeowners_path": ".github/CODEOWNERS", "codeowners_errors": []},  # r2 valid
            {"has_codeowners": True, "codeowners_path": "CODEOWNERS", "codeowners_errors": [{"m": "bad"}]},  # r3
            {"has_codeowners": True, "codeowners_path": "CODEOWNERS", "codeowners_errors": [{"m": "bad"}]},  # re-check r3
            {"has_codeowners": False, "codeowners_errors": []},  # r4
            {"has_codeowners": False, "codeowners_errors": []},  # re-check r4
            {"has_codeowners": False, "codeowners_errors": []},  # r5
            {"has_codeowners": False, "codeowners_errors": []},  # re-check r5
        ]
        mock_prompt_co.return_value = {"success": True, "dry_run": False}
        mock_dom.side_effect = [
            {"delete_branch_on_merge": False, "error": None},
            {"delete_branch_on_merge": True, "error": None},
            {"delete_branch_on_merge": False, "error": None},
            {"delete_branch_on_merge": None, "error": "dom err"},
            {"delete_branch_on_merge": True, "error": None},
        ]
        mock_enable_dom.side_effect = [
            {"success": True},
            {"success": False, "error": "403"},
        ]
        stale_six = [{"name": f"b{i}", "days_since_last_commit": 100 + i} for i in range(6)]
        mock_stale.side_effect = [
            {"stale_branch_count": 0, "stale_branches": [], "error": None},
            {"stale_branch_count": 6, "stale_branches": stale_six, "error": None},
            {"stale_branch_count": None, "stale_branches": [], "error": "stale err"},
            {"stale_branch_count": 0, "stale_branches": [], "error": None},
            {"stale_branch_count": 0, "stale_branches": [], "error": None},
        ]
        mock_create.side_effect = [
            {"success": True},
            {"success": False, "error": "422"},
        ]

        auditor = GitHubRulesetAuditor("tok")
        auditor.authenticated_user = {"login": "me"}
        auditor.authenticated_user_id = 1
        manifest = auditor.process_repos(
            username="me",
            apply_ruleset=True,
            dry_run=False,
            setup_codeowners=True,
            require_codeowners=True,
            enable_delete_branch_on_merge=True,
            protect_tags=True,
            tag_pattern="v*",
        )
        assert len(manifest) == 5
        assert manifest[0]["action_taken"] == "ruleset_created"
        assert manifest[4]["action_taken"] == "creation_failed"
        assert manifest[0]["delete_branch_on_merge"] is True
        auditor.print_summary()

    @patch.object(GitHubRulesetAuditor, "check_ci_status_check_parity", return_value={"has_workflows": False, "observed_check_runs": [], "unrequired_ci_jobs": [], "missing_ci_contexts": [], "mismatched_integration_ids": [], "error": None})
    @patch.object(GitHubRulesetAuditor, "check_actions_workflow_permissions", return_value={"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False, "error": None})
    @patch.object(GitHubRulesetAuditor, "check_dependabot_alerts", return_value={"dependabot_alerts": False, "error": None})
    @patch.object(GitHubRulesetAuditor, "check_security_and_analysis", return_value={"secret_scanning": None, "secret_scanning_push_protection": None, "dependabot_security_updates": None, "error": None})
    @patch.object(GitHubRulesetAuditor, "check_security_md", return_value={"has_security_md": False, "security_md_path": None, "error": None})
    @patch.object(GitHubRulesetAuditor, "check_tag_protection_ruleset", return_value={"has_tag_ruleset": False})
    @patch.object(GitHubRulesetAuditor, "create_default_ruleset")
    @patch.object(GitHubRulesetAuditor, "check_stale_branches")
    @patch.object(GitHubRulesetAuditor, "check_delete_branch_on_merge")
    @patch.object(GitHubRulesetAuditor, "check_codeowners")
    @patch.object(GitHubRulesetAuditor, "get_legacy_branch_protection")
    @patch.object(GitHubRulesetAuditor, "check_default_branch_ruleset")
    @patch.object(GitHubRulesetAuditor, "get_repos")
    @patch.object(GitHubRulesetAuditor, "get_authenticated_user")
    def test_process_repos_dry_run_modes(
        self, mock_user, mock_repos, mock_ruleset, mock_legacy, mock_co, mock_dom, mock_stale, _mock_create,
        _m_tag_check, _m_sec_md, _m_sec_analysis, _m_dep_alerts, _m_actions, _m_ci_parity,
    ):
        mock_user.return_value = {"login": "me", "id": 1}
        mock_repos.return_value = [{"name": "r1", "full_name": "me/r1", "default_branch": "main", "html_url": "u1"}]
        mock_ruleset.return_value = {"has_ruleset": False}
        mock_legacy.return_value = {"has_legacy_protection": False}
        mock_co.return_value = {"has_codeowners": True, "codeowners_path": "CODEOWNERS", "codeowners_errors": []}
        mock_dom.return_value = {"delete_branch_on_merge": False, "error": None}
        mock_stale.return_value = {"stale_branch_count": 0, "stale_branches": [], "error": None}

        auditor = GitHubRulesetAuditor("tok")
        manifest = auditor.process_repos(
            username="me", apply_ruleset=True, dry_run=True, require_codeowners=True,
            enable_delete_branch_on_merge=True, protect_tags=True,
        )
        assert manifest[0]["action_taken"] == "dry_run_would_create"

    @patch.object(GitHubRulesetAuditor, "create_default_ruleset")
    @patch.object(GitHubRulesetAuditor, "get_authenticated_user")
    def test_apply_from_csv_all_paths(self, mock_user, mock_create, tmp_path):
        mock_user.return_value = {"login": "me", "id": 1}
        csv_file = tmp_path / "m.csv"
        with open(csv_file, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["repo_name", "full_name", "has_ruleset", "apply_protection"])
            writer.writerow(["skip", "me/skip", "False", "NO"])
            writer.writerow(["done", "me/done", "True", "YES"])
            writer.writerow(["ok", "me/ok", "False", "YES"])
            writer.writerow(["fail", "org/fail", "False", "YES"])

        auditor = GitHubRulesetAuditor("tok")
        auditor.authenticated_user = {"login": "me"}
        dry = auditor.apply_from_csv(str(csv_file), dry_run=True)
        assert dry == {"applied": 2, "skipped": 1, "failed": 0, "already_protected": 1}

        mock_create.side_effect = [{"success": True}, {"success": False, "error": "boom"}]
        real = auditor.apply_from_csv(str(csv_file), dry_run=False)
        assert real == {"applied": 1, "skipped": 1, "failed": 1, "already_protected": 1}

    def test_main_error_and_csv_modes(self, tmp_path, monkeypatch):
        import github_ruleset_auditor as mod

        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["prog", "-u", "me"])
        with pytest.raises(SystemExit):
            mod.main()

        monkeypatch.setattr(sys, "argv", ["prog", "-u", "me", "-t", "tok", "--stale-branch-days", "-1"])
        with pytest.raises(SystemExit):
            mod.main()

        monkeypatch.setattr(sys, "argv", ["prog", "-f", str(tmp_path / "missing.csv"), "-t", "tok"])
        with pytest.raises(SystemExit):
            mod.main()

        csv_file = tmp_path / "real.csv"
        csv_file.write_text("repo_name,full_name,has_ruleset,apply_protection\n")
        monkeypatch.setattr(sys, "argv", ["prog", "-f", str(csv_file), "-t", "tok", "--dry-run"])
        with patch.object(GitHubRulesetAuditor, "apply_from_csv") as mock_apply:
            mod.main()
            mock_apply.assert_called_once_with(str(csv_file), dry_run=True)

    @patch("requests.get")
    def test_main_single_repo_mode(self, mock_get, monkeypatch):
        import github_ruleset_auditor as mod

        # 404 repo lookup
        mock_get.return_value = Mock(status_code=404)
        monkeypatch.setattr(sys, "argv", ["prog", "-u", "me", "-r", "missing", "-t", "tok"])
        with patch.object(GitHubRulesetAuditor, "get_authenticated_user"):
            with pytest.raises(SystemExit):
                mod.main()

        repo_ok = Mock(status_code=200)
        repo_ok.json.return_value = {"default_branch": "main", "delete_branch_on_merge": False}
        mock_get.return_value = repo_ok
        monkeypatch.setattr(
            sys, "argv",
            ["prog", "-u", "me", "-r", "demo", "-t", "tok", "--apply", "--setup-codeowners",
             "--require-codeowners", "--enable-delete-branch-on-merge"]
        )
        with patch.object(GitHubRulesetAuditor, "get_authenticated_user"), \
             patch.object(GitHubRulesetAuditor, "check_default_branch_ruleset", return_value={"has_ruleset": False}), \
             patch.object(GitHubRulesetAuditor, "get_legacy_branch_protection", return_value={"has_legacy_protection": False}), \
             patch.object(GitHubRulesetAuditor, "check_codeowners", side_effect=[
                 {"has_codeowners": False, "codeowners_errors": []},
                 {"has_codeowners": True, "codeowners_path": ".github/CODEOWNERS", "codeowners_errors": []},
             ]), \
             patch.object(GitHubRulesetAuditor, "prompt_setup_codeowners", return_value={"success": True, "mode": "pr", "pr_url": "url"}), \
             patch.object(GitHubRulesetAuditor, "check_stale_branches", return_value={"stale_branch_count": 1, "stale_branches": [{"name": "old", "days_since_last_commit": 100, "last_commit_date": "2026-01-01"}], "error": None}), \
             patch.object(GitHubRulesetAuditor, "enable_delete_branch_on_merge", return_value={"success": True}), \
             patch.object(GitHubRulesetAuditor, "create_default_ruleset", return_value={"success": True}):
            mod.main()

    def test_main_single_repo_dry_run_and_full_scan(self, tmp_path, monkeypatch):
        import github_ruleset_auditor as mod

        repo_ok = Mock(status_code=200)
        repo_ok.json.return_value = {"default_branch": "main", "delete_branch_on_merge": False}
        monkeypatch.setattr(
            sys, "argv",
            ["prog", "-u", "me", "-r", "demo", "-t", "tok", "--apply", "--dry-run", "--enable-delete-branch-on-merge"]
        )
        with patch("requests.get", return_value=repo_ok), \
             patch.object(GitHubRulesetAuditor, "get_authenticated_user"), \
             patch.object(GitHubRulesetAuditor, "check_default_branch_ruleset", return_value={"has_ruleset": True, "ruleset_name": "rs", "enforcement": "active", "is_active": True, "missing_rules": [], "is_fully_protected": True}), \
             patch.object(GitHubRulesetAuditor, "get_legacy_branch_protection", return_value={"has_legacy_protection": False}), \
             patch.object(GitHubRulesetAuditor, "check_codeowners", return_value={"has_codeowners": True, "codeowners_path": "CODEOWNERS", "codeowners_errors": [{"e": 1}]}), \
             patch.object(GitHubRulesetAuditor, "check_stale_branches", return_value={"stale_branch_count": 0, "stale_branches": [], "error": None}):
            mod.main()

        monkeypatch.setattr(sys, "argv", ["prog", "-u", "me", "-t", "tok", "--output-dir", str(tmp_path)])
        with patch.object(GitHubRulesetAuditor, "process_repos"), \
             patch.object(GitHubRulesetAuditor, "save_manifest", return_value=("a.json", "a.csv")), \
             patch.object(GitHubRulesetAuditor, "print_summary"):
            mod.main()


class TestSecurityAndRulesetEnhancements:
    """Test repo-level security audits, extra ruleset rules, and tag protection."""

    @patch("requests.get")
    def test_check_security_and_analysis_from_repo_data_and_fetch(self, mock_get):
        auditor = GitHubRulesetAuditor("tok")
        res = auditor.check_security_and_analysis(
            "o", "r",
            repo_data={
                "security_and_analysis": {
                    "secret_scanning": {"status": "enabled"},
                    "secret_scanning_push_protection": {"status": "disabled"},
                    "dependabot_security_updates": {"status": "enabled"},
                }
            },
        )
        assert res["secret_scanning"] is True
        assert res["secret_scanning_push_protection"] is False
        assert res["dependabot_security_updates"] is True
        mock_get.assert_not_called()

        ok = Mock(status_code=200)
        ok.json.return_value = {"security_and_analysis": None}
        mock_get.return_value = ok
        assert auditor.check_security_and_analysis("o", "r")["secret_scanning"] is None

        mock_get.return_value = Mock(status_code=403, text="forbidden")
        assert "403" in auditor.check_security_and_analysis("o", "r")["error"]

    @patch("requests.get")
    def test_check_dependabot_alerts(self, mock_get):
        auditor = GitHubRulesetAuditor("tok")
        mock_get.return_value = Mock(status_code=204)
        assert auditor.check_dependabot_alerts("o", "r")["dependabot_alerts"] is True
        mock_get.return_value = Mock(status_code=404)
        assert auditor.check_dependabot_alerts("o", "r")["dependabot_alerts"] is False
        mock_get.return_value = Mock(status_code=500, text="err")
        assert auditor.check_dependabot_alerts("o", "r")["dependabot_alerts"] is None

    @patch("requests.get")
    def test_check_actions_workflow_permissions(self, mock_get):
        auditor = GitHubRulesetAuditor("tok")
        ok = Mock(status_code=200)
        ok.json.return_value = {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        }
        mock_get.return_value = ok
        res = auditor.check_actions_workflow_permissions("o", "r")
        assert res["default_workflow_permissions"] == "read"
        assert res["can_approve_pull_request_reviews"] is False

        mock_get.return_value = Mock(status_code=403, text="denied")
        assert "403" in auditor.check_actions_workflow_permissions("o", "r")["error"]

    @patch("requests.get")
    def test_check_security_md(self, mock_get):
        auditor = GitHubRulesetAuditor("tok")
        mock_get.side_effect = [Mock(status_code=404), Mock(status_code=200)]
        res = auditor.check_security_md("o", "r")
        assert res == {"has_security_md": True, "security_md_path": "SECURITY.md", "error": None}

        mock_get.side_effect = None
        mock_get.return_value = Mock(status_code=404)
        assert auditor.check_security_md("o", "r")["has_security_md"] is False

        mock_get.return_value = Mock(status_code=500, text="boom")
        assert auditor.check_security_md("o", "r")["has_security_md"] is None

    @patch.object(GitHubRulesetAuditor, "get_ruleset_details")
    @patch.object(GitHubRulesetAuditor, "get_repo_rulesets")
    def test_check_tag_protection_ruleset(self, mock_list, mock_details):
        auditor = GitHubRulesetAuditor("tok")
        mock_list.return_value = [{"id": 1, "target": "branch"}, {"id": 2, "target": "tag"}]
        mock_details.return_value = {"name": "tags", "enforcement": "active"}
        res = auditor.check_tag_protection_ruleset("o", "r")
        assert res == {"has_tag_ruleset": True, "tag_ruleset_name": "tags", "tag_ruleset_active": True}

        mock_list.return_value = {"error": "500"}
        assert auditor.check_tag_protection_ruleset("o", "r")["has_tag_ruleset"] is None

        mock_list.return_value = []
        assert auditor.check_tag_protection_ruleset("o", "r")["has_tag_ruleset"] is False

    @patch("requests.post")
    def test_create_tag_ruleset_and_extra_branch_rules(self, mock_post):
        ok = Mock(status_code=201)
        ok.json.return_value = {"id": 9}
        mock_post.return_value = ok
        auditor = GitHubRulesetAuditor("tok")
        auditor.authenticated_user_id = 1

        res = auditor.create_tag_ruleset("o", "r", tag_pattern="v*")
        assert res["success"] is True
        tag_payload = mock_post.call_args[1]["json"]
        assert tag_payload["target"] == "tag"
        assert tag_payload["conditions"]["ref_name"]["include"] == ["refs/tags/v*"]

        res2 = auditor.create_default_ruleset(
            "o", "r",
            require_signatures=True,
            require_linear_history=True,
            required_status_checks=["test (3.12)"],
            strict_status_checks=True,
            require_last_push_approval=True,
            required_review_thread_resolution=True,
        )
        assert res2["success"] is True
        rules = mock_post.call_args[1]["json"]["rules"]
        rule_types = {r["type"] for r in rules}
        assert {"required_signatures", "required_linear_history", "required_status_checks"}.issubset(rule_types)
        pr_rule = next(r for r in rules if r["type"] == "pull_request")
        assert pr_rule["parameters"]["require_last_push_approval"] is True
        assert pr_rule["parameters"]["required_review_thread_resolution"] is True

        mock_post.return_value = Mock(status_code=422, text="bad")
        assert auditor.create_tag_ruleset("o", "r")["success"] is False


class TestRequiredStatusChecksAudit:
    @patch.object(GitHubRulesetAuditor, "get_ruleset_details")
    @patch.object(GitHubRulesetAuditor, "get_repo_rulesets")
    def test_check_default_branch_ruleset_missing_status_checks(self, mock_list, mock_details):
        auditor = GitHubRulesetAuditor("tok")
        mock_list.return_value = [{"id": 1}]
        mock_details.return_value = {
            "id": 1,
            "name": "default-branch-protection",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"]}},
            "rules": [
                {"type": "deletion"},
                {"type": "non_fast_forward"},
                {"type": "pull_request"},
            ],
            "bypass_actors": [],
        }
        res = auditor.check_default_branch_ruleset("o", "r", "main")
        assert res["is_fully_protected"] is True
        assert res["has_required_status_checks"] is False
        assert res["strict_required_status_checks_policy"] is None
        assert res["required_status_checks"] == []
        assert res["unpinned_status_checks"] == []

    @patch.object(GitHubRulesetAuditor, "get_ruleset_details")
    @patch.object(GitHubRulesetAuditor, "get_repo_rulesets")
    def test_check_default_branch_ruleset_empty_status_checks(self, mock_list, mock_details):
        auditor = GitHubRulesetAuditor("tok")
        mock_list.return_value = [{"id": 1}]
        mock_details.return_value = {
            "id": 1,
            "name": "main-rules",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"]}},
            "rules": [
                {"type": "deletion"},
                {"type": "non_fast_forward"},
                {"type": "pull_request"},
                {
                    "type": "required_status_checks",
                    "parameters": {
                        "strict_required_status_checks_policy": True,
                        "required_status_checks": [],
                    },
                },
            ],
            "bypass_actors": [],
        }
        res = auditor.check_default_branch_ruleset("o", "r", "main")
        assert res["has_required_status_checks"] is False
        assert res["strict_required_status_checks_policy"] is True
        assert res["required_status_checks"] == []

    @patch.object(GitHubRulesetAuditor, "get_ruleset_details")
    @patch.object(GitHubRulesetAuditor, "get_repo_rulesets")
    def test_check_default_branch_ruleset_pinned_and_unpinned_checks(self, mock_list, mock_details):
        auditor = GitHubRulesetAuditor("tok")
        mock_list.return_value = [{"id": 1}]
        mock_details.return_value = {
            "id": 1,
            "name": "main-rules",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"]}},
            "rules": [
                {"type": "deletion"},
                {"type": "non_fast_forward"},
                {"type": "pull_request"},
                {
                    "type": "required_status_checks",
                    "parameters": {
                        "strict_required_status_checks_policy": False,
                        "required_status_checks": [
                            {"context": "audit", "integration_id": 15368},
                            {"context": "test"},
                            {"integration_id": 15368},
                            "invalid-entry",
                        ],
                    },
                },
            ],
            "bypass_actors": [],
        }
        res = auditor.check_default_branch_ruleset("o", "r", "main")
        assert res["has_required_status_checks"] is True
        assert res["strict_required_status_checks_policy"] is False
        assert res["required_status_checks"] == [
            {"context": "audit", "integration_id": 15368},
            {"context": "test", "integration_id": None},
        ]
        assert res["unpinned_status_checks"] == ["test"]

    @patch("requests.post")
    def test_create_default_ruleset_with_integration_id(self, mock_post):
        ok = Mock(status_code=201)
        ok.json.return_value = {"id": 42}
        mock_post.return_value = ok
        auditor = GitHubRulesetAuditor("tok")
        auditor.authenticated_user_id = 1

        res = auditor.create_default_ruleset(
            "o",
            "r",
            required_status_checks=["audit", "test"],
            strict_status_checks=True,
            required_status_check_integration_id=15368,
        )
        assert res["success"] is True
        rules = mock_post.call_args[1]["json"]["rules"]
        rsc = next(r for r in rules if r["type"] == "required_status_checks")
        assert rsc["parameters"]["strict_required_status_checks_policy"] is True
        assert rsc["parameters"]["required_status_checks"] == [
            {"context": "audit", "integration_id": 15368},
            {"context": "test", "integration_id": 15368},
        ]

    def test_save_manifest_includes_required_status_checks(self, tmp_path):
        auditor = GitHubRulesetAuditor("tok")
        auditor.authenticated_user = {"login": "octocat"}
        auditor.authenticated_user_id = 1
        auditor.manifest = [
            {
                "repo_name": "app",
                "full_name": "octocat/app",
                "default_branch": "main",
                "html_url": "https://github.com/octocat/app",
                "has_ruleset": True,
                "ruleset_name": "default-branch-protection",
                "enforcement": "active",
                "is_active": True,
                "missing_rules": [],
                "has_required_status_checks": True,
                "strict_required_status_checks_policy": False,
                "required_status_checks": [
                    {"context": "audit", "integration_id": 15368},
                    {"context": "test", "integration_id": None},
                ],
                "unpinned_status_checks": ["test"],
                "has_legacy_protection": False,
                "has_codeowners": True,
                "codeowners_path": ".github/CODEOWNERS",
                "codeowners_errors": [],
                "has_security_md": True,
                "security_md_path": "SECURITY.md",
                "has_tag_ruleset": False,
                "secret_scanning": True,
                "secret_scanning_push_protection": True,
                "dependabot_security_updates": True,
                "dependabot_alerts": True,
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
                "delete_branch_on_merge": True,
                "stale_branch_count": 0,
                "stale_branches": [],
                "action_taken": None,
                "error": None,
            }
        ]
        json_path, csv_path = auditor.save_manifest(str(tmp_path))
        with open(json_path) as f:
            data = json.load(f)
        assert data["with_required_status_checks"] == 1
        assert data["without_required_status_checks"] == 0
        assert data["repositories"][0]["required_status_checks"][0]["integration_id"] == 15368

        with open(csv_path) as f:
            rows = list(csv.DictReader(f))
        assert rows[0]["has_required_status_checks"] == "True"
        assert rows[0]["strict_status_checks"] == "False"
        assert rows[0]["required_status_check_contexts"] == "audit;test"
        assert rows[0]["unpinned_status_checks"] == "test"

    def test_process_repos_reports_status_check_warnings_and_creation(self, capsys):
        auditor = GitHubRulesetAuditor("tok")
        auditor.authenticated_user = {"login": "octocat"}
        auditor.authenticated_user_id = 1
        repos = [
            {"name": "r1", "full_name": "octocat/r1", "default_branch": "main", "html_url": "u1"},
            {"name": "r2", "full_name": "octocat/r2", "default_branch": "main", "html_url": "u2"},
            {"name": "r3", "full_name": "octocat/r3", "default_branch": "main", "html_url": "u3"},
        ]
        with patch.object(auditor, "get_authenticated_user"), \
             patch.object(auditor, "get_repos", return_value=repos), \
             patch.object(auditor, "check_default_branch_ruleset", side_effect=[
                 {
                     "has_ruleset": True, "ruleset_name": "p1", "enforcement": "active",
                     "is_active": True, "missing_rules": [], "is_fully_protected": True,
                     "has_required_status_checks": False, "strict_required_status_checks_policy": None,
                     "required_status_checks": [], "unpinned_status_checks": [], "bypass_actors": [],
                 },
                 {
                     "has_ruleset": True, "ruleset_name": "p2", "enforcement": "active",
                     "is_active": True, "missing_rules": [], "is_fully_protected": True,
                     "has_required_status_checks": True, "strict_required_status_checks_policy": False,
                     "required_status_checks": [{"context": "test", "integration_id": None}],
                     "unpinned_status_checks": ["test"], "bypass_actors": [],
                 },
                 {"has_ruleset": False},
             ]), \
             patch.object(auditor, "check_tag_protection_ruleset", return_value={"has_tag_ruleset": False}), \
             patch.object(auditor, "get_legacy_branch_protection", return_value={"has_legacy_protection": False}), \
             patch.object(auditor, "check_codeowners", return_value={"has_codeowners": False, "codeowners_errors": []}), \
             patch.object(auditor, "check_security_md", return_value={"has_security_md": False}), \
             patch.object(auditor, "check_security_and_analysis", return_value={}), \
             patch.object(auditor, "check_dependabot_alerts", return_value={}), \
             patch.object(auditor, "check_actions_workflow_permissions", return_value={}), \
             patch.object(auditor, "check_delete_branch_on_merge", return_value={"delete_branch_on_merge": True}), \
             patch.object(auditor, "check_stale_branches", return_value={"stale_branch_count": 0, "stale_branches": []}), \
             patch.object(auditor, "check_ci_status_check_parity", return_value={"has_workflows": False, "observed_check_runs": [], "unrequired_ci_jobs": [], "missing_ci_contexts": [], "mismatched_integration_ids": [], "error": None}), \
             patch.object(auditor, "create_default_ruleset", return_value={"success": True}):
            manifest = auditor.process_repos(
                username="octocat",
                apply_ruleset=True,
                required_status_checks=["audit"],
                strict_status_checks=True,
                required_status_check_integration_id=15368,
            )

        out = capsys.readouterr().out
        assert "required_status_checks: missing or empty" in out
        assert "strict_required_status_checks_policy: disabled" in out
        assert "Unpinned status checks (no integration_id): test" in out
        assert manifest[2]["has_required_status_checks"] is True
        assert manifest[2]["required_status_checks"] == [{"context": "audit", "integration_id": 15368}]
        assert manifest[2]["unpinned_status_checks"] == []

    def test_main_single_repo_reports_status_checks(self, capsys):
        repo_resp = Mock(status_code=200)
        repo_resp.json.return_value = {"default_branch": "main", "delete_branch_on_merge": True}
        with patch("sys.argv", ["prog", "-u", "octocat", "-r", "my-repo", "-t", "tok"]), \
             patch.object(GitHubRulesetAuditor, "get_authenticated_user"), \
             patch("requests.get", return_value=repo_resp), \
             patch.object(GitHubRulesetAuditor, "check_default_branch_ruleset", return_value={
                 "has_ruleset": True, "ruleset_name": "main-rules", "enforcement": "active",
                 "is_active": True, "missing_rules": [], "is_fully_protected": True,
                 "has_required_status_checks": True, "strict_required_status_checks_policy": False,
                 "required_status_checks": [{"context": "test", "integration_id": None}],
                 "unpinned_status_checks": ["test"],
             }), \
             patch.object(GitHubRulesetAuditor, "get_legacy_branch_protection", return_value={"has_legacy_protection": False}), \
             patch.object(GitHubRulesetAuditor, "check_codeowners", return_value={"has_codeowners": False, "codeowners_errors": []}), \
             patch.object(GitHubRulesetAuditor, "check_stale_branches", return_value={"stale_branch_count": 0, "stale_branches": []}):
            from github_ruleset_auditor import main
            main()

        out = capsys.readouterr().out
        assert "required_status_checks: test" in out
        assert "strict_required_status_checks_policy: disabled" in out
        assert "Unpinned status checks (no integration_id): test" in out


class TestCIWorkflowParityAudit:
    @patch("requests.get")
    def test_check_ci_parity_no_workflows_dir(self, mock_get):
        auditor = GitHubRulesetAuditor("tok")
        mock_get.return_value = Mock(status_code=404)
        res = auditor.check_ci_status_check_parity("o", "r", "main", [])
        assert res["has_workflows"] is False
        assert res["unrequired_ci_jobs"] == []
        assert res["missing_ci_contexts"] == []
        assert res["mismatched_integration_ids"] == []
        assert res["error"] is None

    @patch("requests.get")
    def test_check_ci_parity_workflows_error_and_non_yaml(self, mock_get):
        auditor = GitHubRulesetAuditor("tok")
        mock_get.return_value = Mock(status_code=500, text="boom")
        res = auditor.check_ci_status_check_parity("o", "r", "main", [])
        assert res["has_workflows"] is None
        assert "500" in res["error"]

        non_yaml = Mock(status_code=200)
        non_yaml.json.return_value = [{"name": "README.md"}]
        mock_get.return_value = non_yaml
        res2 = auditor.check_ci_status_check_parity("o", "r", "main", [])
        assert res2["has_workflows"] is False

    @patch("requests.get")
    def test_check_ci_parity_check_runs_error(self, mock_get):
        auditor = GitHubRulesetAuditor("tok")
        wf_ok = Mock(status_code=200)
        wf_ok.json.return_value = [{"name": "ci.yml"}]
        mock_get.side_effect = [wf_ok, Mock(status_code=403, text="forbidden")]
        res = auditor.check_ci_status_check_parity("o", "r", "main", [])
        assert res["has_workflows"] is True
        assert "403" in res["error"]

    @patch("requests.get")
    def test_check_ci_parity_detects_gaps_and_mismatches(self, mock_get):
        auditor = GitHubRulesetAuditor("tok")
        wf_ok = Mock(status_code=200)
        wf_ok.json.return_value = [{"name": "ci.yml"}]
        runs_ok = Mock(status_code=200)
        runs_ok.json.return_value = {
            "check_runs": [
                {"name": "audit", "app": {"id": 15368}},
                {"name": "test", "app": {"id": 15368}},
                {"name": "docker", "app": {"id": 15368}},
                {"name": "audit", "app": {"id": 15368}},
                {"name": "", "app": {"id": 15368}},
                "invalid",
            ]
        }
        mock_get.side_effect = [wf_ok, runs_ok]
        res = auditor.check_ci_status_check_parity(
            "o",
            "r",
            "main",
            required_status_checks=[
                {"context": "audit", "integration_id": 15368},
                {"context": "test", "integration_id": None},
                {"context": "legacy-job", "integration_id": 15368},
            ],
        )
        assert res["has_workflows"] is True
        assert res["unrequired_ci_jobs"] == ["docker"]
        assert res["missing_ci_contexts"] == ["legacy-job"]
        assert res["mismatched_integration_ids"] == [
            {"context": "test", "expected_integration_id": 15368, "actual_integration_id": None}
        ]

    def test_process_repos_and_main_report_ci_parity(self, capsys):
        auditor = GitHubRulesetAuditor("tok")
        auditor.authenticated_user = {"login": "octocat"}
        auditor.authenticated_user_id = 1
        repos = [
            {"name": "r1", "full_name": "octocat/r1", "default_branch": "main", "html_url": "u1"},
            {"name": "r2", "full_name": "octocat/r2", "default_branch": "main", "html_url": "u2"},
        ]
        with patch.object(auditor, "get_authenticated_user"), \
             patch.object(auditor, "get_repos", return_value=repos), \
             patch.object(auditor, "check_default_branch_ruleset", return_value={
                 "has_ruleset": True, "ruleset_name": "main-rules", "enforcement": "active",
                 "is_active": True, "missing_rules": [], "is_fully_protected": True,
                 "has_required_status_checks": True, "strict_required_status_checks_policy": True,
                 "required_status_checks": [{"context": "audit", "integration_id": 15368}],
                 "unpinned_status_checks": [], "bypass_actors": [],
             }), \
             patch.object(auditor, "check_ci_status_check_parity", side_effect=[
                 {
                     "has_workflows": True,
                     "observed_check_runs": [{"context": "audit", "integration_id": 15368}],
                     "unrequired_ci_jobs": ["docker"],
                     "missing_ci_contexts": ["old-check"],
                     "mismatched_integration_ids": [
                         {"context": "audit", "expected_integration_id": 15368, "actual_integration_id": 999}
                     ],
                     "error": None,
                 },
                 {
                     "has_workflows": True,
                     "observed_check_runs": [{"context": "audit", "integration_id": 15368}],
                     "unrequired_ci_jobs": [],
                     "missing_ci_contexts": [],
                     "mismatched_integration_ids": [],
                     "error": None,
                 },
             ]), \
             patch.object(auditor, "check_tag_protection_ruleset", return_value={"has_tag_ruleset": False}), \
             patch.object(auditor, "get_legacy_branch_protection", return_value={"has_legacy_protection": False}), \
             patch.object(auditor, "check_codeowners", return_value={"has_codeowners": False, "codeowners_errors": []}), \
             patch.object(auditor, "check_security_md", return_value={"has_security_md": False}), \
             patch.object(auditor, "check_security_and_analysis", return_value={}), \
             patch.object(auditor, "check_dependabot_alerts", return_value={}), \
             patch.object(auditor, "check_actions_workflow_permissions", return_value={}), \
             patch.object(auditor, "check_delete_branch_on_merge", return_value={"delete_branch_on_merge": True}), \
             patch.object(auditor, "check_stale_branches", return_value={"stale_branch_count": 0, "stale_branches": []}):
            auditor.process_repos(username="octocat")

        out = capsys.readouterr().out
        assert "CI jobs not required in ruleset: docker" in out
        assert "Required checks not observed on main: old-check" in out
        assert "Integration ID mismatch: audit (expected 15368, got 999)" in out
        assert "CI parity: all observed checks required and matched" in out

        repo_resp = Mock(status_code=200)
        repo_resp.json.return_value = {"default_branch": "main", "delete_branch_on_merge": True}
        with patch("sys.argv", ["prog", "-u", "octocat", "-r", "my-repo", "-t", "tok"]), \
             patch.object(GitHubRulesetAuditor, "get_authenticated_user"), \
             patch("requests.get", return_value=repo_resp), \
             patch.object(GitHubRulesetAuditor, "check_default_branch_ruleset", return_value={
                 "has_ruleset": True, "ruleset_name": "main-rules", "enforcement": "active",
                 "is_active": True, "missing_rules": [], "is_fully_protected": True,
                 "has_required_status_checks": True, "strict_required_status_checks_policy": True,
                 "required_status_checks": [{"context": "audit", "integration_id": 15368}],
                 "unpinned_status_checks": [],
             }), \
             patch.object(GitHubRulesetAuditor, "check_ci_status_check_parity", return_value={
                 "has_workflows": True,
                 "observed_check_runs": [{"context": "audit", "integration_id": 15368}],
                 "unrequired_ci_jobs": ["test"],
                 "missing_ci_contexts": ["gone"],
                 "mismatched_integration_ids": [
                     {"context": "audit", "expected_integration_id": 15368, "actual_integration_id": None}
                 ],
                 "error": None,
             }), \
             patch.object(GitHubRulesetAuditor, "get_legacy_branch_protection", return_value={"has_legacy_protection": False}), \
             patch.object(GitHubRulesetAuditor, "check_codeowners", return_value={"has_codeowners": False, "codeowners_errors": []}), \
             patch.object(GitHubRulesetAuditor, "check_stale_branches", return_value={"stale_branch_count": 0, "stale_branches": []}):
            from github_ruleset_auditor import main
            main()

        out2 = capsys.readouterr().out
        assert "CI jobs not required in ruleset: test" in out2
        assert "Required checks not observed on main: gone" in out2
        assert "Integration ID mismatch: audit (expected 15368, got None)" in out2

    def test_save_manifest_includes_ci_parity_fields(self, tmp_path):
        auditor = GitHubRulesetAuditor("tok")
        auditor.authenticated_user = {"login": "octocat"}
        auditor.authenticated_user_id = 1
        auditor.manifest = [
            {
                "repo_name": "app",
                "full_name": "octocat/app",
                "default_branch": "main",
                "html_url": "https://github.com/octocat/app",
                "has_ruleset": True,
                "ruleset_name": "default-branch-protection",
                "enforcement": "active",
                "is_active": True,
                "missing_rules": [],
                "has_required_status_checks": True,
                "strict_required_status_checks_policy": True,
                "required_status_checks": [{"context": "audit", "integration_id": 15368}],
                "unpinned_status_checks": [],
                "has_workflows": True,
                "unrequired_ci_jobs": ["docker"],
                "missing_ci_contexts": ["old"],
                "mismatched_integration_ids": [
                    {"context": "audit", "expected_integration_id": 15368, "actual_integration_id": None}
                ],
                "has_legacy_protection": False,
                "has_codeowners": True,
                "codeowners_path": ".github/CODEOWNERS",
                "codeowners_errors": [],
                "has_security_md": True,
                "security_md_path": "SECURITY.md",
                "has_tag_ruleset": False,
                "secret_scanning": True,
                "secret_scanning_push_protection": True,
                "dependabot_security_updates": True,
                "dependabot_alerts": True,
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
                "delete_branch_on_merge": True,
                "stale_branch_count": 0,
                "stale_branches": [],
                "action_taken": None,
                "error": None,
            }
        ]
        _, csv_path = auditor.save_manifest(str(tmp_path))
        with open(csv_path) as f:
            rows = list(csv.DictReader(f))
        assert rows[0]["has_workflows"] == "True"
        assert rows[0]["unrequired_ci_jobs"] == "docker"
        assert rows[0]["missing_ci_contexts"] == "old"
        assert rows[0]["mismatched_integration_ids"] == "audit"


class TestHtmlReport:
    def _sample_manifest(self):
        return {
            "generated_at": "2027-01-02T06:35:19+00:00",
            "authenticated_user": "alice",
            "repositories": [
                {
                    "full_name": "alice/clean-repo",
                    "html_url": "https://github.com/alice/clean-repo",
                    "default_branch": "main",
                    "has_ruleset": True,
                    "is_active": True,
                    "enforcement": "active",
                    "missing_rules": [],
                    "has_tag_ruleset": True,
                    "has_codeowners": True,
                    "codeowners_errors": [],
                    "has_security_md": True,
                    "secret_scanning": True,
                    "secret_scanning_push_protection": True,
                    "dependabot_alerts": True,
                    "dependabot_security_updates": True,
                    "unrequired_ci_jobs": [],
                    "missing_ci_contexts": [],
                    "delete_branch_on_merge": True,
                    "stale_branch_count": 0,
                    "error": None,
                },
                {
                    "full_name": "alice/problem-repo",
                    "html_url": "https://github.com/alice/problem-repo",
                    "default_branch": "main",
                    "has_ruleset": False,
                    "is_active": None,
                    "enforcement": None,
                    "missing_rules": ["deletion"],
                    "has_tag_ruleset": False,
                    "has_codeowners": False,
                    "codeowners_errors": [],
                    "has_security_md": False,
                    "secret_scanning": False,
                    "secret_scanning_push_protection": False,
                    "dependabot_alerts": False,
                    "dependabot_security_updates": False,
                    "unrequired_ci_jobs": ["test"],
                    "missing_ci_contexts": ["lint"],
                    "delete_branch_on_merge": False,
                    "stale_branch_count": 3,
                    "error": "500: boom",
                },
                {
                    "full_name": "alice/inactive-repo",
                    "html_url": "https://github.com/alice/inactive-repo",
                    "default_branch": "main",
                    "has_ruleset": True,
                    "is_active": False,
                    "enforcement": "disabled",
                    "missing_rules": [],
                    "has_tag_ruleset": True,
                    "has_codeowners": True,
                    "codeowners_errors": ["bad line"],
                    "has_security_md": True,
                    "secret_scanning": True,
                    "secret_scanning_push_protection": True,
                    "dependabot_alerts": True,
                    "dependabot_security_updates": True,
                    "unrequired_ci_jobs": [],
                    "missing_ci_contexts": [],
                    "delete_branch_on_merge": True,
                    "stale_branch_count": 0,
                    "error": None,
                },
            ],
        }

    def test_render_html_report_includes_issues_and_valid_js_escape(self):
        from github_ruleset_auditor import render_html_report

        html_out = render_html_report(self._sample_manifest(), source_label="sample.json")
        assert "GitHub Ruleset Audit Report" in html_out
        assert "alice/clean-repo" in html_out
        assert "alice/problem-repo" in html_out
        assert "No ruleset" in html_out
        assert "Ruleset disabled" in html_out
        assert "Secret scanning off" in html_out
        assert "Push protection off" in html_out
        assert "Dependabot alerts off" in html_out
        assert "Dependabot updates off" in html_out
        assert "Missing CODEOWNERS" in html_out
        assert "CODEOWNERS errors (1)" in html_out
        assert "Missing SECURITY.md" in html_out
        assert "No tag ruleset" in html_out
        assert "Unrequired CI jobs (1)" in html_out
        assert "Missing CI contexts (1)" in html_out
        assert "Auto-delete branch off" in html_out
        assert "3 stale branch(es)" in html_out
        assert "Error: 500: boom" in html_out
        assert '""":"&quot;"' not in html_out
        assert "const map = {'&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;', \"'\": '&#39;'};" in html_out
        assert "Tag &amp; Remediation Guide" in html_out
        assert "const TAG_DOCS =" in html_out
        assert "openDrawer(" in html_out
        assert "drawer-fields" in html_out
        assert "FIELD_LABELS" in html_out
        assert "drawer-copy" in html_out

    def test_write_html_report_creates_file(self, tmp_path):
        from github_ruleset_auditor import write_html_report

        path = write_html_report(self._sample_manifest(), output_dir=str(tmp_path), source_label="m.json")
        assert os.path.exists(path)
        assert os.path.basename(path).startswith("ruleset_report_")
        assert path.endswith(".html")

    def test_cli_report_from_json_works_without_token(self, tmp_path, monkeypatch, capsys):
        from github_ruleset_auditor import main

        manifest_path = tmp_path / "ruleset_manifest_test.json"
        manifest_path.write_text(json.dumps(self._sample_manifest()))
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        monkeypatch.setattr(
            sys,
            "argv",
            ["github-ruleset-auditor", "--report-from-json", str(manifest_path), "--output-dir", str(tmp_path)],
        )
        main()
        captured = capsys.readouterr()
        assert "HTML report saved:" in captured.out
        html_files = list(tmp_path.glob("ruleset_report_*.html"))
        assert len(html_files) == 1

    def test_cli_report_from_json_missing_file_exits(self, tmp_path, monkeypatch):
        from github_ruleset_auditor import main

        monkeypatch.setattr(
            sys,
            "argv",
            ["github-ruleset-auditor", "--report-from-json", str(tmp_path / "nope.json")],
        )
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1

    def test_cli_full_scan_with_html_report(self, tmp_path, monkeypatch, capsys):
        from github_ruleset_auditor import GitHubRulesetAuditor, main

        manifest_path = tmp_path / "ruleset_manifest_20270102_000000.json"
        csv_path = tmp_path / "ruleset_manifest_20270102_000000.csv"
        manifest_path.write_text(json.dumps(self._sample_manifest()))
        csv_path.write_text("repo_name\n")

        monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
        monkeypatch.setattr(GitHubRulesetAuditor, "process_repos", lambda self, **kw: [])
        monkeypatch.setattr(GitHubRulesetAuditor, "save_manifest", lambda self, d: (str(manifest_path), str(csv_path)))
        monkeypatch.setattr(GitHubRulesetAuditor, "print_summary", lambda self: None)
        monkeypatch.setattr(
            sys,
            "argv",
            ["github-ruleset-auditor", "-u", "alice", "--output-dir", str(tmp_path), "--html-report"],
        )
        main()
        captured = capsys.readouterr()
        assert "HTML:" in captured.out
        assert len(list(tmp_path.glob("ruleset_report_*.html"))) == 1

    def test_issue_tag_docs_stay_in_sync_with_emitted_tags_and_docs(self):
        import re
        import shutil
        import subprocess
        import tempfile
        from pathlib import Path
        from github_ruleset_auditor import ISSUE_TAG_DOCS, render_html_report

        html_out = render_html_report(self._sample_manifest(), source_label="sync.json")
        match = re.search(r"const REPOS = (\[.*?\]);", html_out, re.S)
        assert match, "Expected REPOS JSON array in rendered HTML"
        repos = json.loads(match.group(1))
        emitted_tags = {tag for repo in repos for tag, _, _ in repo["issues"]}
        assert emitted_tags.issubset(ISSUE_TAG_DOCS.keys()), (
            f"Emitted tags missing from ISSUE_TAG_DOCS: {emitted_tags - set(ISSUE_TAG_DOCS)}"
        )

        # Every literal data-tag="..." or statusPill(..., "key") in HTML must exist in ISSUE_TAG_DOCS
        literal_tags = set(re.findall(r'data-tag="([a-z0-9-]+)"', html_out))
        pill_tags = set(re.findall(r'statusPill\([^)]*,\s*"([a-z0-9-]+)"\)', html_out))
        unknown_ui_tags = (literal_tags | pill_tags) - set(ISSUE_TAG_DOCS)
        assert not unknown_ui_tags, f"UI tags missing from ISSUE_TAG_DOCS: {unknown_ui_tags}"

        # Passing pills must have dedicated passing copy, and no-ruleset must not auto-enable delete_branch_on_merge
        for pass_tag in (
            "no-ruleset", "no-tag-ruleset", "no-secret-scanning", "no-push-protection",
            "no-dependabot-alerts", "no-codeowners", "no-security-md",
            "no-delete-on-merge", "stale-branches",
        ):
            assert ISSUE_TAG_DOCS[pass_tag].get("pass_label"), f"{pass_tag} missing pass_label"
            assert ISSUE_TAG_DOCS[pass_tag].get("pass_meaning"), f"{pass_tag} missing pass_meaning"
        assert "--enable-delete-branch-on-merge" not in ISSUE_TAG_DOCS["no-ruleset"]["cmd"]
        assert ISSUE_TAG_DOCS["no-delete-on-merge"].get("risk_warning")
        assert "drawer-risk-ack" in html_out

        # Check content (not just key names) in docs/AUDIT_TAGS.md
        docs_path = Path(__file__).resolve().parent.parent / "docs" / "AUDIT_TAGS.md"
        docs_text = docs_path.read_text(encoding="utf-8")
        for key, doc in ISSUE_TAG_DOCS.items():
            assert f"`{key}`" in docs_text, f"Missing key `{key}` in docs/AUDIT_TAGS.md"
            assert doc["meaning"] in docs_text, f"Meaning drift for `{key}` in docs/AUDIT_TAGS.md"
            assert doc["impact"] in docs_text, f"Impact drift for `{key}` in docs/AUDIT_TAGS.md"
            assert doc["remediation"] in docs_text, f"Remediation drift for `{key}` in docs/AUDIT_TAGS.md"
            assert doc["cmd"] in docs_text, f"Command drift for `{key}` in docs/AUDIT_TAGS.md"

        # Validate generated JavaScript syntax when Node.js is available
        node = shutil.which("node")
        if node:
            script_match = re.search(r"<script>(.*)</script>", html_out, re.S)
            assert script_match, "Expected <script> block in HTML output"
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=True) as tf:
                tf.write(script_match.group(1))
                tf.flush()
                proc = subprocess.run([node, "--check", tf.name], capture_output=True, text=True)
                assert proc.returncode == 0, f"Generated JS syntax error:\n{proc.stderr}"


class TestRepoOwnerAndVisibilityFixes:
    def test_get_repos_uses_user_repos_for_authenticated_private_and_all(self):
        from github_ruleset_auditor import GitHubRulesetAuditor

        auditor = GitHubRulesetAuditor("token")
        auditor.authenticated_user = {"login": "alice", "id": 1}

        for visibility in ("private", "all"):
            with patch("requests.get") as mock_get:
                mock_get.return_value = Mock(status_code=200, json=lambda: [])
                auditor.get_repos(username="alice", visibility=visibility)
                called_url = mock_get.call_args[0][0]
                called_params = mock_get.call_args[1]["params"]
                assert called_url == "https://api.github.com/user/repos"
                assert called_params["visibility"] == visibility
                assert called_params["affiliation"] == "owner"

    def test_get_repos_uses_users_endpoint_for_public_or_other_user(self):
        from github_ruleset_auditor import GitHubRulesetAuditor

        auditor = GitHubRulesetAuditor("token")
        auditor.authenticated_user = {"login": "alice", "id": 1}

        with patch("requests.get") as mock_get:
            mock_get.return_value = Mock(status_code=200, json=lambda: [])
            auditor.get_repos(username="alice", visibility="public")
            assert mock_get.call_args[0][0] == "https://api.github.com/users/alice/repos"

        with patch("requests.get") as mock_get:
            mock_get.return_value = Mock(status_code=200, json=lambda: [])
            auditor.get_repos(username="bob", visibility="all")
            assert mock_get.call_args[0][0] == "https://api.github.com/users/bob/repos"

    def test_process_repos_uses_each_repos_actual_owner(self):
        from github_ruleset_auditor import GitHubRulesetAuditor

        auditor = GitHubRulesetAuditor("token")
        auditor.authenticated_user = {"login": "alice", "id": 1}
        auditor.authenticated_user_id = 1
        repo = {
            "name": "collab-repo",
            "full_name": "other-owner/collab-repo",
            "owner": {"login": "other-owner"},
            "default_branch": "main",
            "html_url": "https://github.com/other-owner/collab-repo",
            "delete_branch_on_merge": True,
        }
        seen_owners = []

        def record_ruleset(owner, repo_name, branch):
            seen_owners.append(owner)
            return {"has_ruleset": False}

        with patch.object(auditor, "get_repos", return_value=[repo]), \
             patch.object(auditor, "check_default_branch_ruleset", side_effect=record_ruleset), \
             patch.object(auditor, "check_ci_status_check_parity", return_value={"has_workflows": False}), \
             patch.object(auditor, "check_tag_protection_ruleset", return_value={"has_tag_ruleset": False}), \
             patch.object(auditor, "get_legacy_branch_protection", return_value={"has_legacy_protection": False}), \
             patch.object(auditor, "check_codeowners", return_value={"has_codeowners": False}), \
             patch.object(auditor, "check_security_md", return_value={"has_security_md": False}), \
             patch.object(auditor, "check_security_and_analysis", return_value={}), \
             patch.object(auditor, "check_dependabot_alerts", return_value={}), \
             patch.object(auditor, "check_actions_workflow_permissions", return_value={}), \
             patch.object(auditor, "check_delete_branch_on_merge", return_value={"delete_branch_on_merge": True}), \
             patch.object(auditor, "check_stale_branches", return_value={"stale_branch_count": 0, "stale_branches": []}):
            auditor.process_repos(username="alice", visibility="all")

        assert seen_owners == ["other-owner"]
