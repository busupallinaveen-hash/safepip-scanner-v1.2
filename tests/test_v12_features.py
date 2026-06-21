"""
safe-pip v1.2 test suite

Covers everything new in v1.2: the _KNOWN_DANGEROUS reason-text bug fix,
deprecated-package replacement suggestions, dependency-tree analysis
(--deps), requirements-file parsing, scan-file/batch, HTML reports, and
the --fail-on-warn / --fail-on-high CI exit-code flags.

Run with: pytest tests/test_v12_features.py
"""

import json
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest
from click.testing import CliRunner

from safe_pip.cli import main
from safe_pip.scanner import (
    _score_local,
    _suggested_replacement,
    _KNOWN_DANGEROUS,
    _KNOWN_THREATS,
    get_dependencies,
    parse_requirements,
)
from safe_pip.report import render_html, write_html_report


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mock_pypi(pkg="testpkg", version="1.0.0", **overrides):
    base = {
        "name": pkg, "version": version, "summary": "A test package",
        "author": "Alice", "license": "MIT", "requires_python": ">=3.8",
        "homepage": "https://example.com", "keywords": "", "release_count": 10,
        "age_years": 3.0, "requires_dist": [], "yanked": False,
        "pypi_exists": True,
    }
    base.update(overrides)
    return base


def _mock_urlopen(body: dict):
    raw = json.dumps(body).encode()
    mock_resp = MagicMock()
    mock_resp.read.return_value = raw
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


def _fake_result(pkg, decision, score=0, verdict="LOW", suggested_replacement=None):
    """Build a scan()-shaped result dict for mocking safe_pip.cli.scan directly,
    so CI-flag tests don't depend on live PyPI scoring for a package landing
    in the WARN band."""
    return {
        "package": pkg,
        "pypi": {"version": "1.0.0"},
        "typo": {"likely_typosquat": False, "similar_legit_package": None},
        "ai": {
            "score": score, "verdict": verdict, "decision": decision,
            "decision_reason": f"test reason for {pkg}",
            "findings": [], "analysis": "",
            "suggested_replacement": suggested_replacement,
        },
        "elapsed": 0.01,
    }


_TYPO_NONE = {"known_threat": False, "likely_typosquat": False,
              "similar_legit_package": None, "highest_similarity": 0, "top_matches": []}
_OSV_NONE = {"total": 0, "cve_ids": [], "error": None}


def _write_reqs(tmp_path, content):
    f = tmp_path / "requirements.txt"
    f.write_text(content)
    return str(f)


# ---------------------------------------------------------------------------
# Regression: the v1.1 _KNOWN_DANGEROUS reason-text bug
# ---------------------------------------------------------------------------

class TestKnownDangerousBugFix:
    """v1.1's _score_local built the known-dangerous reason lookup by
    indexing a *set* (unordered) and reading from a *dict's* values
    (insertion-ordered) — every package silently got a different
    package's reason text. v1.2 fixes this by reading straight from
    the dict's own items."""

    @pytest.mark.parametrize("pkg,expected_reason", list(_KNOWN_DANGEROUS.items()))
    def test_each_known_dangerous_package_gets_its_own_reason(self, pkg, expected_reason):
        result = _score_local(pkg, _mock_pypi(pkg), _TYPO_NONE, _OSV_NONE)
        assert result["decision_reason"] == expected_reason[:80]
        assert result["decision"] == "BLOCK"

    def test_reasons_are_not_cross_assigned(self):
        reasons = {
            pkg: _score_local(pkg, _mock_pypi(pkg), _TYPO_NONE, _OSV_NONE)["decision_reason"]
            for pkg in _KNOWN_DANGEROUS
        }
        # Every package's reported reason must match its own entry, never
        # another package's — this is exactly what the old bug got wrong.
        for pkg, reason in reasons.items():
            assert reason == _KNOWN_DANGEROUS[pkg][:80]

    def test_cli_scan_pycrypto_shows_correct_reason(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "pycrypto"])
        assert "Abandoned since 2014" in result.output
        # The old bug would show colorama's reason instead
        assert "credential stealer" not in result.output


# ---------------------------------------------------------------------------
# Suggested replacements (deprecated-but-legitimate packages)
# ---------------------------------------------------------------------------

class TestSuggestedReplacements:
    @pytest.mark.parametrize("pkg,expected", [
        ("pycrypto", "pycryptodome"),
        ("nose", "pytest"),
        ("mock", "unittest.mock"),
        ("easy_install", "pip"),
    ])
    def test_mapping(self, pkg, expected):
        assert _suggested_replacement(pkg) == expected

    def test_unmapped_package_returns_none(self):
        assert _suggested_replacement("requests") is None

    def test_score_local_attaches_replacement_and_finding(self):
        r = _score_local("nose", _mock_pypi("nose"), _TYPO_NONE, _OSV_NONE)
        assert r["suggested_replacement"] == "pytest"
        assert any(f["category"] == "Deprecated" for f in r["findings"])

    def test_known_dangerous_package_also_gets_replacement(self):
        # pycrypto is both known-dangerous AND has a suggested replacement
        r = _score_local("pycrypto", _mock_pypi("pycrypto"), _TYPO_NONE, _OSV_NONE)
        assert r["decision"] == "BLOCK"
        assert r["suggested_replacement"] == "pycryptodome"

    def test_cli_scan_shows_suggested_replacement(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "pycrypto"])
        assert "Suggested replacement" in result.output
        assert "pycryptodome" in result.output

    def test_cli_scan_json_includes_suggested_replacement(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "pycrypto", "--json"])
        parsed = json.loads(result.output)
        assert parsed["suggested_replacement"] == "pycryptodome"

    def test_cli_scan_json_null_when_not_applicable(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "flask", "--json"])
        parsed = json.loads(result.output)
        assert parsed["suggested_replacement"] is None


# ---------------------------------------------------------------------------
# Dependency-tree analysis (--deps)
# ---------------------------------------------------------------------------

class TestGetDependencies:
    def test_basic_extraction(self):
        pypi = _mock_pypi(requires_dist=[
            "charset-normalizer<4,>=2", "idna<4,>=2.5",
            "urllib3<3,>=1.21.1", "certifi>=2017.4.17",
        ])
        assert get_dependencies(pypi) == ["charset-normalizer", "idna", "urllib3", "certifi"]

    def test_skips_extras_gated_dependencies(self):
        pypi = _mock_pypi(requires_dist=[
            "requests", 'PySocks!=1.5.7,>=1.5.6 ; extra == "socks"',
        ])
        deps = get_dependencies(pypi)
        assert deps == ["requests"]
        assert "PySocks" not in deps

    def test_no_pypi_data_returns_empty(self):
        assert get_dependencies(None) == []

    def test_dedupes_same_package_different_specifiers(self):
        pypi = _mock_pypi(requires_dist=["foo>=1", "foo<2"])
        assert get_dependencies(pypi) == ["foo"]

    def test_no_requires_dist_returns_empty(self):
        pypi = _mock_pypi(requires_dist=[])
        assert get_dependencies(pypi) == []


class TestScanDepsFlag:
    def test_deps_tree_shown(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "requests", "--deps"])
        assert result.exit_code == 0
        assert "Dependencies of requests" in result.output

    def test_deps_json_includes_dependencies_key(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "requests", "--deps", "--json"])
        parsed = json.loads(result.output)
        assert "dependencies" in parsed
        assert isinstance(parsed["dependencies"], list)

    def test_no_deps_flag_omits_dependencies_key(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "requests", "--json"])
        parsed = json.loads(result.output)
        assert "dependencies" not in parsed


# ---------------------------------------------------------------------------
# Requirements-file parsing
# ---------------------------------------------------------------------------

class TestParseRequirements:
    def test_basic(self):
        text = "requests==2.34.2\nflask==3.1.3\nrequestss\n"
        assert parse_requirements(text) == ["requests", "flask", "requestss"]

    def test_skips_comments_and_blank_lines(self):
        text = "requests==2.34.2\n\n# a full-line comment\nflask  # inline comment\n"
        assert parse_requirements(text) == ["requests", "flask"]

    def test_skips_pip_option_flags(self):
        text = "-r other.txt\n-e .\n--index-url https://example.com\nrequests\n"
        assert parse_requirements(text) == ["requests"]

    def test_handles_various_specifiers(self):
        text = "numpy>=1.20\npandas<=2.0\nscipy~=1.7\ndjango!=4.0\n"
        assert parse_requirements(text) == ["numpy", "pandas", "scipy", "django"]

    def test_empty_and_comment_only(self):
        assert parse_requirements("") == []
        assert parse_requirements("# only comments\n\n   \n") == []


# ---------------------------------------------------------------------------
# scan-file / batch commands
# ---------------------------------------------------------------------------

class TestScanFileCommand:
    def test_basic_table_output(self, tmp_path):
        path = _write_reqs(tmp_path, "requests==2.34.2\nflask==3.1.3\nrequestss\n")
        runner = CliRunner()
        result = runner.invoke(main, ["scan-file", path])
        assert "requests" in result.output
        assert "flask" in result.output
        assert "requestss" in result.output
        assert "BLOCK" in result.output
        assert result.exit_code == 1  # requestss is a confirmed typosquat -> blocks the run

    def test_all_clean_exits_0(self, tmp_path):
        path = _write_reqs(tmp_path, "requests==2.34.2\nflask==3.1.3\n")
        runner = CliRunner()
        result = runner.invoke(main, ["scan-file", path])
        assert result.exit_code == 0

    def test_json_output_shape(self, tmp_path):
        path = _write_reqs(tmp_path, "requests==2.34.2\n")
        runner = CliRunner()
        result = runner.invoke(main, ["scan-file", path, "--json"])
        parsed = json.loads(result.output)
        assert parsed["file"] == path
        assert len(parsed["results"]) == 1
        assert parsed["results"][0]["package"] == "requests"
        assert "decision" in parsed["results"][0]

    def test_missing_file_errors(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan-file", "/nonexistent/requirements.txt"])
        assert result.exit_code != 0

    def test_empty_requirements_file(self, tmp_path):
        path = _write_reqs(tmp_path, "# only comments\n\n")
        runner = CliRunner()
        result = runner.invoke(main, ["scan-file", path])
        assert result.exit_code == 0
        assert "No package requirements found" in result.output

    def test_summary_line_counts(self, tmp_path):
        path = _write_reqs(tmp_path, "requests==2.34.2\nflask==3.1.3\nrequestss\n")
        runner = CliRunner()
        result = runner.invoke(main, ["scan-file", path])
        assert "3 scanned" in result.output
        assert "2 OK" in result.output
        assert "1 blocked" in result.output


class TestBatchAlias:
    def test_batch_behaves_like_scan_file(self, tmp_path):
        path = _write_reqs(tmp_path, "requests==2.34.2\n")
        runner = CliRunner()
        r1 = runner.invoke(main, ["scan-file", path])
        r2 = runner.invoke(main, ["batch", path])
        assert r1.exit_code == r2.exit_code == 0
        assert "requests" in r1.output and "requests" in r2.output

    def test_batch_and_scan_file_in_help(self):
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert "batch" in result.output
        assert "scan-file" in result.output

    def test_update_and_update_db_both_in_help(self):
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert "update" in result.output
        assert "update-db" in result.output


# ---------------------------------------------------------------------------
# CI/CD exit-code flags: --fail-on-warn / --fail-on-high
# Mocked against safe_pip.cli.scan so the WARN-band case is deterministic
# and doesn't depend on live PyPI metadata drifting a real package's score.
# ---------------------------------------------------------------------------

class TestScanFileCIFlags:
    def test_fail_on_warn_fails_on_warn_only(self, tmp_path):
        path = _write_reqs(tmp_path, "warnpkg\n")
        with patch("safe_pip.cli.scan",
                    side_effect=lambda pkg, **kw: _fake_result(pkg, "WARN", 40, "MEDIUM")):
            runner = CliRunner()
            result = runner.invoke(main, ["scan-file", path, "--fail-on-warn"])
        assert result.exit_code == 1

    def test_fail_on_high_ignores_warn_only(self, tmp_path):
        path = _write_reqs(tmp_path, "warnpkg\n")
        with patch("safe_pip.cli.scan",
                    side_effect=lambda pkg, **kw: _fake_result(pkg, "WARN", 40, "MEDIUM")):
            runner = CliRunner()
            result = runner.invoke(main, ["scan-file", path, "--fail-on-high"])
        assert result.exit_code == 0

    def test_default_ignores_warn_only(self, tmp_path):
        path = _write_reqs(tmp_path, "warnpkg\n")
        with patch("safe_pip.cli.scan",
                    side_effect=lambda pkg, **kw: _fake_result(pkg, "WARN", 40, "MEDIUM")):
            runner = CliRunner()
            result = runner.invoke(main, ["scan-file", path])
        assert result.exit_code == 0

    def test_fail_on_high_fails_on_block(self, tmp_path):
        path = _write_reqs(tmp_path, "blockpkg\n")
        with patch("safe_pip.cli.scan",
                    side_effect=lambda pkg, **kw: _fake_result(pkg, "BLOCK", 95, "HIGH")):
            runner = CliRunner()
            result = runner.invoke(main, ["scan-file", path, "--fail-on-high"])
        assert result.exit_code == 1

    def test_fail_on_warn_also_fails_on_block(self, tmp_path):
        path = _write_reqs(tmp_path, "blockpkg\n")
        with patch("safe_pip.cli.scan",
                    side_effect=lambda pkg, **kw: _fake_result(pkg, "BLOCK", 95, "HIGH")):
            runner = CliRunner()
            result = runner.invoke(main, ["scan-file", path, "--fail-on-warn"])
        assert result.exit_code == 1

    def test_default_passes_install_only(self, tmp_path):
        path = _write_reqs(tmp_path, "okpkg\n")
        with patch("safe_pip.cli.scan",
                    side_effect=lambda pkg, **kw: _fake_result(pkg, "INSTALL", 0, "LOW")):
            runner = CliRunner()
            result = runner.invoke(main, ["scan-file", path])
        assert result.exit_code == 0


# ---------------------------------------------------------------------------
# HTML report generation
# ---------------------------------------------------------------------------

class TestHTMLReport:
    def test_render_html_contains_package_names(self):
        results = [_fake_result("alpha", "INSTALL"), _fake_result("beta", "BLOCK", 90, "HIGH")]
        html_str = render_html("requirements.txt", results)
        assert "alpha" in html_str
        assert "beta" in html_str
        assert "<html" in html_str.lower()
        assert "</html>" in html_str.lower()

    def test_render_html_escapes_package_names(self):
        results = [_fake_result("<script>alert(1)</script>", "INSTALL")]
        html_str = render_html("requirements.txt", results)
        assert "<script>alert(1)</script>" not in html_str
        assert "&lt;script&gt;" in html_str

    def test_render_html_has_risk_summary_and_counts(self):
        results = [
            _fake_result("a", "INSTALL"), _fake_result("b", "INSTALL"),
            _fake_result("c", "WARN", 40, "MEDIUM"),
            _fake_result("d", "BLOCK", 95, "HIGH"),
        ]
        html_str = render_html("requirements.txt", results)
        assert "Installed" in html_str
        assert "Warned" in html_str
        assert "Blocked" in html_str

    def test_write_html_report_creates_file(self, tmp_path):
        out = tmp_path / "report.html"
        results = [_fake_result("alpha", "INSTALL")]
        path = write_html_report(str(out), "requirements.txt", results)
        assert Path(path).exists()
        assert "alpha" in Path(path).read_text(encoding="utf-8")

    def test_empty_results_does_not_crash(self):
        html_str = render_html("requirements.txt", [])
        assert "<html" in html_str.lower()

    def test_cli_scan_file_html_flag(self, tmp_path):
        reqs_path = _write_reqs(tmp_path, "requests==2.34.2\n")
        out = tmp_path / "report.html"
        runner = CliRunner()
        result = runner.invoke(main, ["scan-file", reqs_path, "--html", str(out)])
        assert result.exit_code == 0
        assert out.exists()
        assert "requests" in out.read_text(encoding="utf-8")
        assert "HTML report written" in result.output


# ---------------------------------------------------------------------------
# `update` command
# ---------------------------------------------------------------------------

class TestUpdateCommand:
    def test_update_runs_and_lists_three_steps(self):
        runner = CliRunner()
        result = runner.invoke(main, ["update"])
        assert result.exit_code == 0
        assert "Top package feed" in result.output
        assert "Typosquat database" in result.output
        assert "Known malicious package list" in result.output

    def test_update_succeeds_with_mocked_feed(self):
        fake_feed = _mock_urlopen({"rows": [{"project": "a"}, {"project": "b"}, {"project": "c"}]})
        with patch("urllib.request.urlopen", return_value=fake_feed):
            runner = CliRunner()
            result = runner.invoke(main, ["update"])
        assert result.exit_code == 0
        assert "3 entries" in result.output

    def test_update_handles_feed_failure_gracefully(self):
        with patch("urllib.request.urlopen", side_effect=OSError("network down")):
            runner = CliRunner()
            result = runner.invoke(main, ["update"])
        assert result.exit_code == 0
        assert "could not fetch" in result.output

    def test_update_reports_typosquat_and_dangerous_counts(self):
        runner = CliRunner()
        result = runner.invoke(main, ["update"])
        assert str(len(_KNOWN_THREATS)) in result.output
        assert str(len(_KNOWN_DANGEROUS)) in result.output

    def test_update_db_still_works_unchanged(self):
        runner = CliRunner()
        result = runner.invoke(main, ["update-db"])
        assert result.exit_code == 0
        assert "threat database" in result.output.lower()


# ---------------------------------------------------------------------------
# v1.2: wording-clarity fixes
#
# Found via independent testing: (1) legitimate, well-established packages
# not on the curated _TRUSTED list were labeled "unknown package" even
# though PyPI metadata had already been successfully fetched for them by
# that point in the code — misleading, since "unknown" implies no data.
# (2) trusted packages with CVE history showed "N historical CVE(s)" with
# no clarification, which beginners could misread as a current threat.
# ---------------------------------------------------------------------------

class TestWordingClarityFixes:
    def test_non_curated_package_not_called_unknown(self):
        r = _score_local("nose", _mock_pypi("nose", release_count=14), _TYPO_NONE, _OSV_NONE)
        assert "unknown" not in r["analysis"].lower()
        assert "unknown" not in r["decision_reason"].lower()

    def test_non_curated_package_analysis_mentions_release_count(self):
        r = _score_local("mock", _mock_pypi("mock", release_count=40), _TYPO_NONE, _OSV_NONE)
        assert "40 release" in r["analysis"]
        assert "curated" in r["analysis"]

    def test_non_curated_fallback_reason_says_less_popular(self):
        r = _score_local("mock", _mock_pypi("mock", release_count=40), _TYPO_NONE, _OSV_NONE)
        assert r["decision_reason"].startswith("Less-popular package")

    def test_cli_scan_nose_has_no_unknown_wording(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "nose"])
        assert "unknown package" not in result.output.lower()
        assert "less-popular package" in result.output.lower()

    def test_trusted_package_cve_finding_does_not_overclaim_fixed_status(self):
        pypi = _mock_pypi("requests", release_count=163, age_years=12.0)
        osv = {"total": 13, "cve_ids": ["CVE-2018-18074", "CVE-2023-32681", "CVE-2024-35195"]}
        r = _score_local("requests", pypi, _TYPO_NONE, osv)
        cve_finding = next(f for f in r["findings"] if f["category"] == "CVE")
        # Must not claim version-specific "fixed" status we never verified
        assert "fixed" not in cve_finding["text"].lower()
        assert "not specific to the version" in cve_finding["text"]
        # Must still surface the count and remain informational, not alarming
        assert "13" in cve_finding["text"]
        assert r["decision"] == "INSTALL"
        assert r["score"] == 0

    def test_trusted_package_with_no_cves_has_no_cve_finding(self):
        pypi = _mock_pypi("flask", release_count=50)
        r = _score_local("flask", pypi, _TYPO_NONE, _OSV_NONE)
        assert not any(f["category"] == "CVE" for f in r["findings"])


# ---------------------------------------------------------------------------
# Existing v1.1 commands keep working unmodified end-to-end
# ---------------------------------------------------------------------------

class TestBackwardsCompatibility:
    def test_scan_still_works(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "flask"])
        assert result.exit_code == 0

    def test_watch_status_in_help(self):
        runner = CliRunner()
        result = runner.invoke(main, ["watch", "--help"])
        assert result.exit_code == 0

    def test_doctor_still_works(self):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor"])
        assert "safe-pip doctor" in result.output
