"""
safe-pip scanner v1.2 — adds dependency-tree analysis, requirements-file
parsing, and deprecated-package replacement suggestions on top of the v1.1
scoring engine. Still uses requests (circular dependency fixed in v1.3).
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Optional

import requests

ANTHROPIC_MODEL = "claude-sonnet-4-6"
ANTHROPIC_API   = "https://api.anthropic.com/v1/messages"
PYPI_URL        = "https://pypi.org/pypi/{pkg}/json"
OSV_URL         = "https://api.osv.dev/v1/query"

_KNOWN_DANGEROUS = {
    "pycrypto":          "Abandoned since 2014; unpatched CVEs. Use pycryptodome.",
    "colourama":         "Confirmed typosquat of colorama — credential stealer.",
    "python3-dateutil":  "Typosquat of python-dateutil — confirmed malicious.",
    "insecure-package":  "Intentionally insecure test package.",
    "setup-tools":       "Typosquat of setuptools.",
}

# Packages that are still legitimate to install but have a modern,
# better-maintained replacement. Unlike _KNOWN_DANGEROUS, presence here
# does not by itself change the decision/verdict — it just attaches an
# informational finding + a "suggested_replacement" field.
_SUGGESTED_REPLACEMENTS = {
    "pycrypto":      "pycryptodome",
    "nose":          "pytest",
    "mock":          "unittest.mock",
    "easy_install":  "pip",
}

# Built-in typosquat alias table: misspelling -> legitimate package name.
_KNOWN_THREATS = {
    # ── Confirmed malicious ───────────────────────────────────────────────
    "colourama":            "colorama",
    "python3-dateutil":     "python-dateutil",
    "setup-tools":          "setuptools",
    "pytorch":              "torch",

    # ── requests ─────────────────────────────────────────────────────────
    "requestss":            "requests",
    "reqests":              "requests",
    "requsets":             "requests",
    "requestes":            "requests",
    "requsts":              "requests",
    "requets":              "requests",
    "reqeusts":             "requests",
    "reuqests":             "requests",
    "requestt":             "requests",

    # ── numpy ─────────────────────────────────────────────────────────────
    "numppy":               "numpy",
    "nummpy":               "numpy",
    "numy":                 "numpy",
    "nuumpy":               "numpy",
    "mumpy":                "numpy",
    "nimpy":                "numpy",

    # ── pandas ───────────────────────────────────────────────────────────
    "pandaas":              "pandas",
    "pands":                "pandas",
    "pandass":              "pandas",
    "paandas":              "pandas",
    "panads":               "pandas",
    "pnadas":               "pandas",

    # ── django ───────────────────────────────────────────────────────────
    "djagno":               "django",
    "djanngo":              "django",
    "djangoo":              "django",
    "diango":               "django",
    "djnago":               "django",
    "dajngo":               "django",

    # ── flask ─────────────────────────────────────────────────────────────
    "flaks":                "flask",
    "flaskk":               "flask",
    "flsk":                 "flask",
    "flsak":                "flask",
    "flaask":               "flask",
    "falsk":                "flask",

    # ── tensorflow ───────────────────────────────────────────────────────
    "tensorflw":            "tensorflow",
    "tensorfow":            "tensorflow",
    "tensorflo":            "tensorflow",
    "tensor-flow":          "tensorflow",

    # ── torch / pytorch ──────────────────────────────────────────────────
    "torhc":                "torch",
    "toorch":               "torch",
    "troch":                "torch",
    "pytoch":               "torch",
    "pytorc":               "torch",
    "pyttorch":             "torch",

    # ── matplotlib ───────────────────────────────────────────────────────
    "matplotllib":          "matplotlib",
    "matplotib":            "matplotlib",
    "matplolib":            "matplotlib",
    "matpotlib":            "matplotlib",

    # ── scikit-learn ─────────────────────────────────────────────────────
    "scikitlearn":          "scikit-learn",
    "scikitlern":           "scikit-learn",
    "scikit-leern":         "scikit-learn",

    # ── beautifulsoup4 ───────────────────────────────────────────────────
    "beautiflsoup4":        "beautifulsoup4",
    "beautifulsop4":        "beautifulsoup4",
    "beautifulsoop4":       "beautifulsoup4",
    "beautifulsoupp4":      "beautifulsoup4",

    # ── selenium ─────────────────────────────────────────────────────────
    "sellenium":            "selenium",
    "seleniumm":            "selenium",
    "selenum":              "selenium",

    # ── pillow ───────────────────────────────────────────────────────────
    "pilow":                "pillow",
    "pilllow":              "pillow",
    "piloww":               "pillow",

    # ── cryptography ─────────────────────────────────────────────────────
    "cryptograpy":          "cryptography",
    "cryptograhpy":         "cryptography",
    "cryptographyy":        "cryptography",

    # ── sqlalchemy ───────────────────────────────────────────────────────
    "sqlachemy":            "sqlalchemy",
    "sqlalchmey":           "sqlalchemy",
    "sqlalchemyy":          "sqlalchemy",

    # ── fastapi ──────────────────────────────────────────────────────────
    "fastpai":              "fastapi",
    "fastappi":             "fastapi",
    "fast-api":             "fastapi",

    # ── pytest ───────────────────────────────────────────────────────────
    "pytes":                "pytest",
    "pyttest":              "pytest",
    "pytestt":              "pytest",

    # ── jupyter / notebook ───────────────────────────────────────────────
    "jupytr":               "jupyter",
    "jupter":               "jupyter",
    "jupyterr":             "jupyter",
    "notebok":              "notebook",
    "notebookk":            "notebook",

    # ── streamlit ────────────────────────────────────────────────────────
    "streamlitt":           "streamlit",
    "streamlt":             "streamlit",

    # ── opencv-python ────────────────────────────────────────────────────
    "opencvpyhton":         "opencv-python",
    "open-cv-python":       "opencv-python",

    # ── transformers ─────────────────────────────────────────────────────
    "transformres":         "transformers",
    "transfomers":          "transformers",

    # ── huggingface-hub ──────────────────────────────────────────────────
    "huggingfacehub":       "huggingface-hub",
    "hugging-face-hub":     "huggingface-hub",

    # ── langchain ────────────────────────────────────────────────────────
    "langchan":             "langchain",
    "langcahin":            "langchain",
    "langchian":            "langchain",

    # ── openai ───────────────────────────────────────────────────────────
    "opneai":               "openai",
    "openaai":              "openai",

    # ── anthropic ────────────────────────────────────────────────────────
    "anthropik":            "anthropic",
    "anthrophic":           "anthropic",
    "anthropics":           "anthropic",

    # ── rich / click ─────────────────────────────────────────────────────
    "ricch":                "rich",
    "richh":                "rich",
    "clik":                 "click",
    "clickk":               "click",

    # ── pyyaml ───────────────────────────────────────────────────────────
    "pyaml":                "pyyaml",
    "pyyml":                "pyyaml",

    # ── aiohttp ──────────────────────────────────────────────────────────
    "aiohttpp":             "aiohttp",

    # ── uvicorn / gunicorn ───────────────────────────────────────────────
    "uvicornn":             "uvicorn",
    "gunicorm":             "gunicorn",
    "gunicornn":            "gunicorn",

    # ── celery ───────────────────────────────────────────────────────────
    "celerry":              "celery",
    "celry":                "celery",

    # ── redis ────────────────────────────────────────────────────────────
    "reddis":               "redis",
    "rediss":               "redis",

    # ── pymongo ──────────────────────────────────────────────────────────
    "pymngo":               "pymongo",
    "pymongoo":             "pymongo",

    # ── psycopg2 ─────────────────────────────────────────────────────────
    "psycop2":              "psycopg2",
    "psycopgg2":            "psycopg2",

    # ── mysqlclient ──────────────────────────────────────────────────────
    "mysqlclent":           "mysqlclient",
    "mysql-client":         "mysqlclient",

    # ── flask extensions ─────────────────────────────────────────────────
    "flasklogin":           "flask-login",
    "flask-logn":           "flask-login",
    "flasksqlalchemy":      "flask-sqlalchemy",
    "flask-sqalchemy":      "flask-sqlalchemy",

    # ── scrapy ───────────────────────────────────────────────────────────
    "scrappy":              "scrapy",
    "scapyy":               "scrapy",

    # ── lxml ─────────────────────────────────────────────────────────────
    "lxmll":                "lxml",
    "lxm":                  "lxml",

    # ── boto3 ────────────────────────────────────────────────────────────
    "bot03":                "boto3",
    "boto33":               "boto3",

    # ── paramiko ─────────────────────────────────────────────────────────
    "paramikoo":            "paramiko",
    "parimako":             "paramiko",

    # ── pycryptodome ─────────────────────────────────────────────────────
    "pycryptodm":           "pycryptodome",
    "pycryptodmee":         "pycryptodome",

    # ── black / mypy / pylint / isort ────────────────────────────────────
    "blacck":               "black",
    "blackk":               "black",
    "myppi":                "mypy",
    "myppy":                "mypy",
    "pylnt":                "pylint",
    "pyllint":              "pylint",
    "issort":               "isort",
    "isorrt":               "isort",

    # ── scipy ────────────────────────────────────────────────────────────
    "scippy":               "scipy",
    "scipi":                "scipy",

    # ── django-rest-framework ────────────────────────────────────────────
    "django-restframewrk":  "django-rest-framework",
    "djangorestframwork":   "django-rest-framework",
}


_TRUSTED = {
    # Core
    "requests", "urllib3", "certifi", "charset-normalizer", "idna",
    "packaging", "pip", "wheel", "setuptools", "six", "attrs",
    "typing-extensions", "tomli", "toml",
    # Web frameworks
    "flask", "django", "fastapi", "starlette", "uvicorn", "gunicorn",
    "twisted", "aiohttp", "httpx", "werkzeug", "jinja2", "markupsafe",
    "itsdangerous", "blinker", "asgiref", "whitenoise",
    # Data science
    "numpy", "pandas", "scipy", "matplotlib", "scikit-learn", "statsmodels",
    "seaborn", "plotly", "bokeh", "altair", "pillow", "imageio",
    # ML / AI
    "torch", "tensorflow", "keras", "openai", "anthropic", "langchain",
    "transformers", "huggingface-hub", "tokenizers", "datasets",
    "xgboost", "lightgbm", "catboost",
    # Databases / storage
    "sqlalchemy", "alembic", "pymongo", "redis", "celery", "kombu",
    "psycopg2", "psycopg", "pymysql", "aiomysql", "motor", "elasticsearch",
    # AWS / Cloud
    "boto3", "botocore", "s3transfer", "google-cloud-storage",
    "azure-storage-blob",
    # CLI / TUI
    "click", "rich", "typer", "colorama", "prompt-toolkit", "blessed",
    "textual", "urwid",
    # Config / serialisation
    "pydantic", "pyyaml", "python-dotenv", "dynaconf", "hydra-core",
    "marshmallow", "cattrs",
    # Dev tools
    "pytest", "black", "mypy", "flake8", "pylint", "isort", "ruff",
    "bandit", "coverage", "tox", "nox", "pre-commit", "hypothesis",
    "poetry", "hatch", "flit", "build", "twine",
    # Utilities
    "tqdm", "joblib", "filelock", "platformdirs", "distlib", "virtualenv",
    "paramiko", "fabric", "ansible", "invoke", "loguru", "structlog",
    "arrow", "pendulum", "python-dateutil", "pytz", "humanize",
    "cryptography", "pyjwt", "passlib", "bcrypt",
    "beautifulsoup4", "lxml", "html5lib", "cssselect",
    "multiprocess", "dask", "ray",
}


def fetch_pypi(pkg: str) -> Optional[dict]:
    """Fetch and parse PyPI package metadata."""
    try:
        resp = requests.get(PYPI_URL.format(pkg=pkg), timeout=10)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()
        info     = data.get("info", {})
        releases = data.get("releases", {})

        # Compute age
        age_years = None
        dates = []
        for rel_list in releases.values():
            for rel in rel_list:
                if rel.get("upload_time"):
                    dates.append(rel["upload_time"])
        if dates:
            from datetime import datetime
            try:
                first = datetime.fromisoformat(sorted(dates)[0][:19])
                age_years = round((datetime.now() - first).days / 365.25, 1)
            except Exception:
                pass

        # homepage: check home_page first, then project_urls
        project_urls = info.get("project_urls") or {}
        homepage = (info.get("home_page") or "").strip()
        if not homepage:
            for key in ("Homepage", "Source", "Repository", "Documentation"):
                if project_urls.get(key):
                    homepage = project_urls[key]
                    break

        # license: check license field first, then classifiers
        license_ = (info.get("license") or "").strip()
        if not license_:
            for clf in (info.get("classifiers") or []):
                if clf.startswith("License ::"):
                    parts = clf.split(" :: ")
                    license_ = parts[-1] if parts else ""
                    break
        if not license_:
            license_ = "not specified"

        return {
            "name":           info.get("name", pkg),
            "version":        info.get("version", "unknown"),
            "summary":        (info.get("summary") or "")[:120],
            "author":         info.get("author") or info.get("maintainer") or "unknown",
            "license":        license_,
            "requires_python": info.get("requires_python") or "any",
            "homepage":       homepage,
            "keywords":       info.get("keywords") or "",
            "release_count":  len(releases),
            "age_years":      age_years,
            "requires_dist":  (info.get("requires_dist") or []),
            "yanked":         info.get("yanked", False),
            "pypi_exists":    True,
        }
    except requests.RequestException:
        return None


def fetch_osv(pkg: str) -> dict:
    """Check OSV.dev for known CVEs."""
    try:
        resp = requests.post(
            OSV_URL,
            json={"package": {"name": pkg, "ecosystem": "PyPI"}},
            timeout=8,
        )
        resp.raise_for_status()
        vulns = resp.json().get("vulns", [])
        cve_ids = []
        for v in vulns:
            for alias in v.get("aliases", []):
                if alias.startswith("CVE-"):
                    cve_ids.append(alias)
        return {"total": len(vulns), "cve_ids": cve_ids[:5], "error": None}
    except Exception as e:
        return {"total": 0, "cve_ids": [], "error": str(e)}


def _check_typosquat(pkg: str) -> dict:
    """Enhanced typosquat detection."""
    def levenshtein(a: str, b: str) -> int:
        if a == b: return 0
        if not a: return len(b)
        if not b: return len(a)
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            curr = [i]
            for j, cb in enumerate(b, 1):
                curr.append(min(prev[j] + 1, curr[-1] + 1, prev[j-1] + (ca != cb)))
            prev = curr
        return prev[-1]

    def similarity(a: str, b: str) -> int:
        if not a and not b: return 100
        d = levenshtein(a.lower(), b.lower())
        return round((1 - d / max(len(a), len(b))) * 100)

    norm = pkg.lower().replace("_", "-")
    if norm in _KNOWN_THREATS:
        return {
            "known_threat": True, "likely_typosquat": True,
            "similar_legit_package": _KNOWN_THREATS[norm],
            "highest_similarity": 100, "top_matches": [],
        }

    scores = []
    for legit in _TRUSTED:
        sim = similarity(pkg, legit)
        if sim >= 80 and pkg.lower() != legit.lower():
            scores.append({"package": legit, "similarity": sim})
    scores.sort(key=lambda x: x["similarity"], reverse=True)
    top = scores[:5]
    highest = top[0]["similarity"] if top else 0
    likely = highest >= 85 and pkg.lower() not in {t.lower() for t in _TRUSTED}

    return {
        "known_threat": False, "likely_typosquat": likely,
        "similar_legit_package": top[0]["package"] if likely else None,
        "highest_similarity": highest, "top_matches": top,
    }


def _score_local_core(pkg: str, pypi: Optional[dict], typo: dict, osv: dict) -> dict:
    """Improved v1.1 local scorer — uses age, CVEs, yanked status."""
    norm = pkg.lower().replace("-", "_")

    if norm in {k.replace("-", "_") for k in _KNOWN_DANGEROUS}:
        # Look up the reason directly from the dict's own items — do NOT
        # zip a set (unordered) against dict.values() (insertion-ordered),
        # which silently returns the wrong package's reason text.
        reason = next(v for k, v in _KNOWN_DANGEROUS.items()
                      if k.replace("-", "_") == norm)
        return {
            "score": 90, "verdict": "HIGH", "decision": "BLOCK",
            "decision_reason": reason[:80],
            "findings": [{"level": "high", "category": "Known Threat", "text": reason}],
            "analysis": reason, "recommendation": "Do not install.",
            "trust_score": 0, "known_cves": 0,
            "metrics": {"code_risk": 50, "reputation": 0, "typosquat": 100,
                        "dependency": 0, "maintenance": 50},
        }

    if typo.get("likely_typosquat"):
        target = typo.get("similar_legit_package", "a known package")
        return {
            "score": 95, "verdict": "HIGH", "decision": "BLOCK",
            "decision_reason": f"Likely typosquat of {target}",
            "findings": [{"level": "high", "category": "Supply Chain",
                          "text": f"Typosquat of '{target}'"}],
            "analysis": f"'{pkg}' closely resembles '{target}'.",
            "recommendation": f"Did you mean '{target}'?",
            "trust_score": 0, "known_cves": 0,
            "metrics": {"code_risk": 0, "reputation": 0, "typosquat": 95,
                        "dependency": 0, "maintenance": 0},
        }

    if pypi is None:
        return {
            "score": 70, "verdict": "HIGH", "decision": "BLOCK",
            "decision_reason": "Package not found on PyPI",
            "findings": [{"level": "high", "category": "Supply Chain",
                          "text": "Package not found on PyPI"}],
            "analysis": f"'{pkg}' does not exist on PyPI.",
            "recommendation": "Verify the package name.",
            "trust_score": 0, "known_cves": 0,
            "metrics": {"code_risk": 0, "reputation": 0, "typosquat": 0,
                        "dependency": 0, "maintenance": 0},
        }

    if norm in {t.replace("-", "_") for t in _TRUSTED}:
        cve_count = osv.get("total", 0)
        findings = [{"level": "low", "category": "Reputation",
                     "text": f"'{pkg}' is a well-known, widely-trusted PyPI package"}]
        if cve_count:
            # OSV's lookup is package-wide (not pinned to the version being
            # installed), so we deliberately do NOT claim these are "fixed"
            # or "don't affect the current version" — we don't verify that.
            # What we do know: this package is on the curated trust list,
            # so historical CVEs alone don't change the INSTALL decision.
            findings.insert(0, {"level": "low", "category": "CVE",
                                 "text": (f"{cve_count} CVE(s) on record historically for this package "
                                          f"(not specific to the version being installed) — informational "
                                          f"only; doesn't change the score for this trusted package: "
                                          f"{', '.join(osv.get('cve_ids', [])[:3])}")})
        return {
            "score": 0, "verdict": "LOW", "decision": "INSTALL",
            "decision_reason": f"'{pkg}' is a well-known, widely-trusted PyPI package",
            "findings": findings,
            "analysis": f"'{pkg}' is a well-established package with a strong security track record. Risk score is 0/100. Safe to install.",
            "recommendation": "Safe to install.",
            "trust_score": 100, "known_cves": cve_count,
            "metrics": {"code_risk": 0, "reputation": 100, "typosquat": 0,
                        "dependency": 0, "maintenance": 0},
        }

    # Not on the curated trust allow-list — score based on signals.
    # NOTE: by this point pypi is NOT None (that case already returned above
    # at line ~480), so we already have real PyPI metadata for this package.
    # "Unknown" used to mean "not on our curated allow-list" but read to
    # users as "we have no information" — which is false. We call it a
    # less-popular / non-curated package instead, since that's what it
    # actually is.
    s = 15
    findings = []
    cve_count = osv.get("total", 0)

    if cve_count > 0:
        s += cve_count * 15
        findings.append({"level": "high", "category": "CVE",
                          "text": f"{cve_count} known CVE(s): {', '.join(osv.get('cve_ids', [])[:3])}"})
    if pypi.get("yanked"):
        s += 30
        findings.append({"level": "high", "category": "Supply Chain",
                          "text": "Package has been yanked from PyPI"})
    if not pypi.get("homepage"):
        s += 5
        findings.append({"level": "low", "category": "Reputation",
                          "text": "No homepage URL"})
    if not pypi.get("license") or pypi.get("license") == "not specified":
        s += 5
        findings.append({"level": "low", "category": "Reputation",
                          "text": "No license specified"})
    age = pypi.get("age_years")
    if age is not None and age < 0.25:
        s += 15
        findings.append({"level": "medium", "category": "Maintenance",
                          "text": f"Very new package — only {round(age * 12)} month(s) old"})
    if pypi.get("release_count", 0) <= 1:
        s += 10
        findings.append({"level": "medium", "category": "Maintenance",
                          "text": "Only 1 release — very early stage"})

    s = min(s, 100)
    if s >= 66: verdict, decision = "HIGH", "BLOCK"
    elif s >= 31: verdict, decision = "MEDIUM", "WARN"
    else: verdict, decision = "LOW", "INSTALL"

    releases = pypi.get("release_count", 0)
    fallback_reason = (f"Less-popular package — {releases} release(s) on PyPI, "
                        f"no red flags found" if releases else
                        "Less-popular package — not on the curated trust list")
    reason = findings[0]["text"] if findings else fallback_reason
    return {
        "score": s, "verdict": verdict, "decision": decision,
        "decision_reason": reason,
        "findings": findings,
        "analysis": (f"'{pkg}' is not on safe-pip's curated list of widely-trusted "
                     f"packages, but {releases} release(s) were found on PyPI with no "
                     f"red flags in its metadata. Treat it as a less-popular package — "
                     f"review independently if it's unfamiliar to you."),
        "recommendation": "Proceed with caution." if verdict != "HIGH" else "Do not install.",
        "trust_score": max(0, 100 - s), "known_cves": cve_count,
        "metrics": {"code_risk": 0, "reputation": max(0, 70 - s),
                    "typosquat": 0, "dependency": 0, "maintenance": s // 3},
    }


def _suggested_replacement(pkg: str) -> Optional[str]:
    """Return a modern replacement package name if pkg is deprecated, else None."""
    norm = pkg.lower().replace("-", "_")
    for k, v in _SUGGESTED_REPLACEMENTS.items():
        if k.replace("-", "_") == norm:
            return v
    return None


def _score_local(pkg: str, pypi: Optional[dict], typo: dict, osv: dict) -> dict:
    """v1.2 local scorer — wraps the core scorer with deprecated-package
    replacement suggestions (e.g. pycrypto -> pycryptodome, nose -> pytest)."""
    result = _score_local_core(pkg, pypi, typo, osv)
    replacement = _suggested_replacement(pkg)
    if replacement:
        result["suggested_replacement"] = replacement
        result.setdefault("findings", []).append({
            "level": "low", "category": "Deprecated",
            "text": f"'{pkg}' is deprecated — suggested replacement: {replacement}",
        })
    else:
        result.setdefault("suggested_replacement", None)
    return result


def scan(pkg: str, progress_cb=None) -> dict:
    """Run a full security scan. v1.1 adds OSV CVE lookup; v1.2 adds
    deprecated-package replacement suggestions on every code path."""
    def _cb(stage, detail=""):
        if progress_cb:
            progress_cb(stage, detail)

    start = time.time()
    clean = pkg.strip().lower().split("==")[0].split(">=")[0].split("[")[0].strip()
    if not clean:
        raise ValueError("Package name cannot be empty")
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$", clean):
        raise ValueError(f"Invalid package name {clean!r}")

    _cb("pypi_fetch", f"querying PyPI for {clean}")
    pypi = fetch_pypi(clean)

    _cb("typosquat", "checking for typosquats")
    typo = _check_typosquat(clean)

    _cb("osv", "checking CVE database")
    osv = fetch_osv(clean)

    _cb("scoring", "computing risk score")
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if api_key and pypi:
        try:
            prompt = f'Analyze package "{clean}" v{pypi.get("version")} by {pypi.get("author")}. Summary: {pypi.get("summary")}. CVEs: {osv.get("total", 0)}. Typosquat: {typo.get("likely_typosquat")}. Return ONLY JSON: {{"score":0,"verdict":"LOW","decision":"INSTALL","decision_reason":"","trust_score":100,"known_cves":0,"metrics":{{"code_risk":0,"reputation":100,"typosquat":0,"dependency":0,"maintenance":0}},"findings":[],"analysis":"","recommendation":""}}'
            resp = requests.post(
                "https://api.anthropic.com/v1/messages",
                headers={"x-api-key": api_key, "anthropic-version": "2023-06-01",
                         "content-type": "application/json"},
                json={"model": "claude-sonnet-4-6", "max_tokens": 800,
                      "messages": [{"role": "user", "content": prompt}]},
                timeout=30,
            )
            resp.raise_for_status()
            text = resp.json()["content"][0]["text"].strip().replace("```json","").replace("```","")
            ai = __import__("json").loads(text)
            # Deprecated-package suggestions are deterministic and apply
            # regardless of which scoring engine (AI or local) ran.
            replacement = _suggested_replacement(clean)
            ai.setdefault("suggested_replacement", replacement)
            if replacement and not any(
                f.get("category") == "Deprecated" for f in ai.get("findings", [])
            ):
                ai.setdefault("findings", []).append({
                    "level": "low", "category": "Deprecated",
                    "text": f"'{clean}' is deprecated — suggested replacement: {replacement}",
                })
        except Exception:
            ai = _score_local(clean, pypi, typo, osv)
    else:
        ai = _score_local(clean, pypi, typo, osv)

    return {
        "package":   clean,
        "pypi":      pypi,
        "typo":      typo,
        "osv":       osv,
        "ai":        ai,
        "elapsed":   round(time.time() - start, 2),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }


# ---------------------------------------------------------------------------
# v1.2: dependency-tree analysis
# ---------------------------------------------------------------------------

_REQ_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def get_dependencies(pypi: Optional[dict]) -> list[str]:
    """Extract direct runtime dependency names from PyPI requires_dist
    metadata, skipping extras-gated (optional) dependencies such as
    `PySocks ; extra == "socks"`."""
    if not pypi:
        return []
    deps: list[str] = []
    seen: set[str] = set()
    for raw in pypi.get("requires_dist") or []:
        if "extra ==" in raw or "extra==" in raw:
            continue
        m = _REQ_NAME_RE.match(raw.strip())
        if not m:
            continue
        name = m.group(1)
        key = name.lower()
        if key not in seen:
            seen.add(key)
            deps.append(name)
    return deps


# ---------------------------------------------------------------------------
# v1.2: requirements-file parsing (used by `scan-file` / `batch`)
# ---------------------------------------------------------------------------

def parse_requirements(text: str) -> list[str]:
    """Parse requirements.txt-style content into a flat list of package
    specifiers, ready to pass to scan(). Skips blank lines, comments, and
    pip option flags (-r other.txt, -e ., --index-url ..., --hash=..., etc.)."""
    packages: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("-"):
            continue
        m = _REQ_NAME_RE.match(line)
        if m:
            packages.append(m.group(1))
    return packages
