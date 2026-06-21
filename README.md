# safe-pip v1.2.0

AI-powered Python package security scanner.

## Install

```
pip install -e .
```

## Usage

```
safe-pip scan requests
safe-pip scan flask --json
safe-pip scan pycrypto --fail-on warn
safe-pip scan requests --deps

safe-pip scan-file requirements.txt
safe-pip scan-file requirements.txt --json
safe-pip scan-file requirements.txt --html report.html
safe-pip scan-file requirements.txt --fail-on-warn
safe-pip scan-file requirements.txt --fail-on-high
safe-pip batch requirements.txt          # alias for scan-file, CI/CD friendly

safe-pip update                          # refresh threat feeds + top package DB
safe-pip update-db                       # legacy: offline threat DB only
safe-pip doctor
safe-pip watch enable
```

## Commands

| Command     | Description                                              |
|-------------|------------------------------------------------------------|
| `scan`      | Scan a package for security risks.                       |
| `scan-file` | Scan all packages in a requirements file.                |
| `batch`     | Alias for `scan-file` — built for CI/CD pipelines and large dependency reviews. |
| `install`   | Scan then install one or more packages.                  |
| `update`    | Refresh threat feeds and top package database.            |
| `update-db` | Update offline threat database (legacy, still supported). |
| `doctor`    | Check safe-pip installation health.                       |
| `watch`     | Manage pip interception across all terminal environments. |

## Features

- PyPI metadata analysis
- Typosquat detection (Levenshtein similarity) with "Did you mean?" suggestions
- Known dangerous package database
- Suggested replacements for deprecated-but-legitimate packages
  (`pycrypto`→`pycryptodome`, `nose`→`pytest`, `mock`→`unittest.mock`, `easy_install`→`pip`)
- Direct dependency-tree analysis (`--deps`)
- Bulk scanning of requirements files (`scan-file` / `batch`)
- Self-contained HTML reports with risk summary, charts, and a package table (`--html`)
- CI/CD-friendly exit codes (`--fail-on-warn`, `--fail-on-high`)
- Claude AI scoring (set `ANTHROPIC_API_KEY`)
- Local rule-based scoring (no API key needed)

## What's new in v1.2

- **`scan-file` / `batch`** — scan every package in a requirements file in one pass.
- **`--deps`** — show a package's direct dependency tree.
- **`--html`** — generate an offline-friendly HTML report (no CDN dependencies) with a
  risk-distribution chart, summary stats, and a full package table.
- **`--fail-on-warn` / `--fail-on-high`** — explicit CI/CD exit-code control for
  `scan-file`/`batch` (`0` = pass, `1` = fail).
- **`update`** — refreshes the top-package feed, typosquat database, and known-malicious
  list as three distinct steps (kept alongside the original `update-db` for backwards
  compatibility).
- **Suggested replacements** — deprecated-but-legitimate packages now get an explicit
  "Suggested replacement" instead of just a generic low-severity finding.
- **Bug fix** — `_score_local`'s known-dangerous reason lookup previously zipped an
  unordered `set` against `dict.values()`, so every known-dangerous package silently
  reported a *different* package's reason text (e.g. scanning `pycrypto` could show
  colorama's credential-stealer warning). Fixed to read directly from the dict's own
  items; covered by regression tests in `tests/test_v12_features.py`.
- **"Unknown package" → "Less-popular package"** — packages not on the curated
  trust list (e.g. `nose`, `mock`) were labeled "unknown package" even though
  safe-pip had already fetched and was displaying real PyPI metadata for them
  (author, release count, etc.) by that point. The wording now correctly
  reflects what's actually true: *not on our curated allow-list*, not *no
  data available*. `decision_reason` and `analysis` now mention the actual
  release count instead.
- **Historical CVE wording clarified** — trusted packages with CVE history
  (e.g. `requests` → "13 historical CVE(s)") now read as informational
  rather than alarming, and are explicit that the OSV lookup is package-wide
  (not pinned to the exact version being installed) — we don't claim CVEs
  are "fixed in the current version" because that isn't actually verified.

## Known Issues (fixed in v1.3)

- Requires `requests` at runtime — cannot scan `requests` itself without circular dependency
- No scan cache — every scan hits the network
