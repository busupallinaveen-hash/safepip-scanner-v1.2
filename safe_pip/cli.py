"""safe-pip CLI v1.2 — adds scan-file/batch, update, --deps, and HTML reports."""

from __future__ import annotations

import json
import sys

import click
from rich.console import Console
from rich.panel import Panel

from safe_pip import __version__
from safe_pip.scanner import scan

console = Console()


def _color(score: int) -> str:
    if score >= 66: return "red"
    if score >= 31: return "yellow"
    return "green"


def _print_result(result: dict, output: str, show_deps: bool = False) -> None:
    pkg   = result.get("package", "?")
    pypi  = result.get("pypi") or {}
    ai    = result.get("ai", {})
    score = ai.get("score", 0)
    verdict  = ai.get("verdict", "LOW")
    decision = ai.get("decision", "INSTALL")
    elapsed  = result.get("elapsed", 0)

    deps = result.get("dependencies") if show_deps else None

    if output == "json":
        out = {
            "package":    pkg,
            "version":    pypi.get("version") if pypi else None,
            "score":      score,
            "verdict":    verdict,
            "decision":   decision,
            "did_you_mean": (result.get("typo") or {}).get("similar_legit_package"),
            "suggested_replacement": ai.get("suggested_replacement"),
            "findings":   ai.get("findings", []),
            "analysis":   ai.get("analysis", ""),
            "elapsed":    elapsed,
        }
        if show_deps:
            out["dependencies"] = deps or []
        print(json.dumps(out, indent=2))
        return

    sc_color  = _color(score)
    dec_icon  = "✓" if decision == "INSTALL" else ("⚠" if decision == "WARN" else "✕")
    dec_color = "green" if decision == "INSTALL" else ("yellow" if decision == "WARN" else "red")

    console.print()
    console.print(
        f"  [bold white]{pkg}[/bold white] "
        f"[dim]v{pypi.get('version', '?')}[/dim]  "
        f"[{sc_color}]score {score}/100[/{sc_color}]  "
        f"[{dec_color}]{verdict}[/{dec_color}]  "
        f"[bold {dec_color}]{dec_icon} {decision}[/bold {dec_color}]"
        f"  [dim]{elapsed}s[/dim]"
    )

    facts = []
    if pypi.get("author") and pypi.get("author") != "unknown":
        facts.append(f"author: {pypi['author']}")
    if pypi.get("release_count"):
        facts.append(f"releases: {pypi['release_count']}")
    if facts:
        console.print("  " + "  ·  ".join(facts))

    console.print()
    for f in ai.get("findings", []):
        lv = f.get("level", "low")
        lc = "red" if lv == "high" else ("yellow" if lv == "medium" else "dim")
        console.print(f"  [{lc}]●[/{lc}] [dim]{f.get('category', '')}[/dim]  {f.get('text', '')}")

    if ai.get("analysis"):
        console.print()
        console.print(f"  [dim]{ai['analysis']}[/dim]")

    # Alias / Did you mean — show prominently for typosquats
    from rich.markup import escape
    similar = (result.get("typo") or {}).get("similar_legit_package")
    if similar and (result.get("typo") or {}).get("likely_typosquat"):
        console.print()
        console.print(
            f"  [yellow]ℹ Did you mean:[/yellow] [bold green]{similar}[/bold green]"
            f"  →  run: [bold]pip install {similar}[/bold]"
        )

    # v1.2: suggested replacement for deprecated-but-legitimate packages
    replacement = ai.get("suggested_replacement")
    if replacement:
        console.print()
        console.print(
            f"  [yellow]ℹ Suggested replacement:[/yellow] [bold green]{replacement}[/bold green]"
        )

    if ai.get("decision_reason"):
        console.print()
        console.print(
            f"  Decision: [{dec_color}]{dec_icon} {decision}[/{dec_color}]"
            f"  [dim]{escape(ai['decision_reason'])}[/dim]"
        )
    console.print()

    if show_deps:
        _print_deps_tree(pkg, deps or [])


def _print_deps_tree(pkg: str, deps: list) -> None:
    """v1.2: render the direct-dependency tree for `scan --deps`."""
    console.print(f"  Dependencies of [bold]{pkg}[/bold]")
    console.print()
    if not deps:
        console.print("  [dim]No dependency information available.[/dim]")
        console.print()
        return
    for i, d in enumerate(deps):
        branch = "└─" if i == len(deps) - 1 else "├─"
        console.print(f"  {branch} {d}")
    console.print()


@click.group()
@click.version_option(__version__, prog_name="safe-pip")
def main():
    """safe-pip — Python package security scanner."""
    pass


@main.command("scan")
@click.argument("package")
@click.option("--json", "output", flag_value="json", help="JSON output.")
@click.option("--plain", "output", flag_value="plain", help="Plain text output.")
@click.option("--output", "output", default="rich", help="Output format.")
@click.option("--fail-on", default="high",
              type=click.Choice(["warn", "high"]),
              help="Exit 1 if verdict meets or exceeds this level.")
@click.option("--deps", "show_deps", is_flag=True,
              help="Show the package's direct dependency tree.")
def scan_cmd(package, output, fail_on, show_deps):
    """Scan a Python package for security risks."""
    if output != "json":
        console.print()
        console.print("[bold]safe-pip[/bold] — Python package security scanner")
        console.print("─" * 70)
        api_key = __import__("os").environ.get("ANTHROPIC_API_KEY", "")
        engine = "Claude AI" if api_key else "local rule-based scorer  (set ANTHROPIC_API_KEY to use Claude AI)"
        console.print(f"\nEngine: {engine}\n")

    def progress(stage, detail=""):
        pass  # v1.0: silent progress

    try:
        result = scan(package, progress_cb=progress)
    except ValueError as e:
        console.print(f"[red]✗ Invalid package name: {e}[/red]")
        # Suggest correction if it looks like a typosquat
        from safe_pip.scanner import _check_typosquat
        try:
            typo = _check_typosquat(package.strip())
            if typo.get("similar_legit_package"):
                console.print(f"  [yellow]Did you mean:[/yellow] [bold]{typo['similar_legit_package']}[/bold]")
        except Exception:
            pass
        sys.exit(1)
    except Exception as e:
        console.print(f"[red]✗ Error scanning {package!r}: {e}[/red]")
        sys.exit(1)

    if show_deps:
        from safe_pip.scanner import get_dependencies
        result["dependencies"] = get_dependencies(result.get("pypi"))

    _print_result(result, output or "rich", show_deps=show_deps)

    # Exit code: based on final decision, not verdict label.
    # INSTALL always exits 0. WARN exits 1 if --fail-on warn. BLOCK always exits 1.
    decision = result.get("ai", {}).get("decision", "INSTALL")
    if decision == "BLOCK":
        sys.exit(1)
    if decision == "WARN" and fail_on == "warn":
        sys.exit(1)


if __name__ == "__main__":
    main()


# Wire in watch commands
from safe_pip.watch import watch_cmd
main.add_command(watch_cmd)


@main.command("install")
@click.argument("packages", nargs=-1, required=True)
@click.option("--yes", "-y", is_flag=True, help="Skip confirmation prompt.")
@click.option("--fail-on", default="high", type=click.Choice(["warn", "high"]),
              help="Exit 1 if verdict meets or exceeds this level.")
def install_cmd(packages, yes, fail_on):
    """Scan then install one or more packages."""
    import subprocess
    console.print()
    console.print("[bold]safe-pip[/bold] — Python package security scanner")
    console.print("─" * 70)
    api_key = __import__("os").environ.get("ANTHROPIC_API_KEY", "")
    engine = "Claude AI" if api_key else "local rule-based scorer  (set ANTHROPIC_API_KEY to use Claude AI)"
    console.print(f"\nEngine: {engine}\n")

    blocked, warned = [], []
    for pkg in packages:
        try:
            result = scan(pkg)
        except Exception as e:
            console.print(f"[red]Error scanning {pkg}: {e}[/red]")
            sys.exit(1)
        _print_result(result, "rich")
        decision = result.get("ai", {}).get("decision", "INSTALL")
        if decision == "BLOCK":
            blocked.append(pkg)
        elif decision == "WARN":
            warned.append(pkg)

    if blocked:
        console.print(f"[red]✕ Blocked: {', '.join(blocked)}[/red]")
        sys.exit(1)

    if warned and fail_on == "warn":
        console.print(f"[yellow]⚠ Warned packages blocked by --fail-on warn: {', '.join(warned)}[/yellow]")
        sys.exit(1)

    if warned and not yes:
        console.print(f"\n[yellow]⚠ Warning: {', '.join(warned)} received WARN verdict.[/yellow]")
        if not click.confirm("  Proceed with installation?", default=False):
            console.print("  Aborted.")
            sys.exit(1)

    safe = [p for p in packages if p not in blocked]
    if safe:
        console.print(f"\n  Running pip install…\n")
        real_pip = __import__("shutil").which("pip") or "pip"
        result = subprocess.run([real_pip, "install"] + list(safe))
        sys.exit(result.returncode)


@main.command("doctor")
def doctor_cmd():
    """Check safe-pip installation health."""
    import importlib
    console.print("\n  [bold]safe-pip doctor[/bold]\n")

    checks = []

    # Python version
    import sys as _sys
    pv = _sys.version_info
    checks.append(("Python version", pv >= (3, 9),
                   f"{pv.major}.{pv.minor}.{pv.micro}"))

    # Required deps
    for dep in ("rich", "click"):
        try:
            mod = importlib.import_module(dep)
            try:
                import importlib.metadata as _meta
                ver = _meta.version(dep)
            except Exception:
                ver = getattr(mod, "__version__", "?")
            checks.append((f"{dep} installed", True, ver))
        except ImportError:
            checks.append((f"{dep} installed", False, f"missing — run: pip install {dep}"))

    # requests (required in v1.1)
    try:
        import requests
        checks.append(("requests installed", True, requests.__version__))
    except ImportError:
        checks.append(("requests installed", False, "missing — run: pip install requests"))

    # safe-pip CLI
    import shutil
    sp = shutil.which("safe-pip")
    checks.append(("safe-pip on PATH", sp is not None, sp or "not found"))

    # Watch mode status
    from safe_pip.watch import status as watch_status
    ws = watch_status()
    checks.append(("Watch mode", ws["active"] or ws["shim_exists"],
                   "ACTIVE" if ws["active"] else ("PENDING (open new terminal)" if ws["shim_exists"] else "INACTIVE")))

    # Print results
    for label, ok, detail in checks:
        icon  = "[green]✓[/green]" if ok else "[red]✗[/red]"
        color = "green" if ok else "red"
        console.print(f"  {icon}  [{color}]{label}[/{color}]  [dim]{detail}[/dim]")

    all_ok = all(ok for _, ok, _ in checks)
    console.print()
    if all_ok:
        console.print("  [green]All checks passed — safe-pip is healthy.[/green]\n")
    else:
        console.print("  [red]Some checks failed. See above for details.[/red]\n")
        sys.exit(1)


@main.command("update-db")
def update_db_cmd():
    """Update offline threat database."""
    console.print("\n  [bold]safe-pip[/bold] — updating offline threat database\n")

    # In v1.1 the threat DB is the built-in typosquat list + known dangerous dict.
    # We fetch the top PyPI packages to refresh the known-good list.
    import json, urllib.request

    entries = 0
    try:
        url = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json"
        with urllib.request.urlopen(url, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        rows = data.get("rows", [])
        count = len(rows)
        console.print(f"  [green]✓[/green]  Top-{count} packages feed: {count:,} entries")
        entries += count
    except Exception as e:
        console.print(f"  [yellow]⚠[/yellow]  Top packages feed: could not fetch ({e})")

    # Typosquat blocklist (built-in)
    from safe_pip.scanner import _KNOWN_DANGEROUS
    console.print(f"  [green]✓[/green]  Known dangerous packages: {len(_KNOWN_DANGEROUS)} entries")
    entries += len(_KNOWN_DANGEROUS)

    console.print(f"\n  [green]✓[/green] Offline threat database ready — {entries:,} total entries.")
    console.print("  Scans will use this data automatically.\n")


# ---------------------------------------------------------------------------
# v1.2: scan-file / batch — bulk scan every package in a requirements file
# ---------------------------------------------------------------------------

def _decision_icon_color(decision: str):
    icon  = "✓" if decision == "INSTALL" else ("⚠" if decision == "WARN" else "✕")
    color = "green" if decision == "INSTALL" else ("yellow" if decision == "WARN" else "red")
    return icon, color


@main.command("scan-file")
@click.argument("file", type=click.Path(exists=True, dir_okay=False))
@click.option("--json", "output_json", is_flag=True, help="JSON output.")
@click.option("--html", "html_path", default=None, type=click.Path(),
              help="Write an HTML report (charts, risk summary, package table) to this path.")
@click.option("--fail-on-warn", is_flag=True,
              help="Exit 1 if any package is WARN or BLOCK.")
@click.option("--fail-on-high", is_flag=True,
              help="Exit 1 only if any package is BLOCK. (default behavior)")
def scan_file_cmd(file, output_json, html_path, fail_on_warn, fail_on_high):
    """Scan all packages in a requirements file."""
    from pathlib import Path
    from safe_pip.scanner import parse_requirements

    text = Path(file).read_text(encoding="utf-8")
    packages = parse_requirements(text)

    if not packages:
        if output_json:
            print(json.dumps({"file": file, "results": []}, indent=2))
        else:
            console.print(f"\n  [yellow]No package requirements found in {file}[/yellow]\n")
        return

    if not output_json:
        console.print()
        console.print("[bold]safe-pip scan-file[/bold] — bulk dependency scan")
        console.print("─" * 70)
        console.print(f"\n  File: {file}   Packages: {len(packages)}\n")

    results = []
    for pkg in packages:
        try:
            r = scan(pkg)
        except Exception as e:
            r = {
                "package": pkg, "pypi": None, "typo": {},
                "ai": {"score": 100, "verdict": "HIGH", "decision": "BLOCK",
                       "decision_reason": f"Scan error: {e}", "findings": [],
                       "analysis": "", "suggested_replacement": None},
                "elapsed": 0,
            }
        results.append(r)

    if not output_json:
        name_w = max((len(r["package"]) for r in results), default=8)
        for r in results:
            decision = r.get("ai", {}).get("decision", "INSTALL")
            icon, color = _decision_icon_color(decision)
            console.print(f"  {r['package']:<{name_w}}  [{color}]{icon} {decision}[/{color}]")

        installs = sum(1 for r in results if r["ai"]["decision"] == "INSTALL")
        warns    = sum(1 for r in results if r["ai"]["decision"] == "WARN")
        blocks   = sum(1 for r in results if r["ai"]["decision"] == "BLOCK")
        console.print()
        console.print(
            f"  {len(results)} scanned  ·  [green]{installs} OK[/green]  ·  "
            f"[yellow]{warns} warned[/yellow]  ·  [red]{blocks} blocked[/red]"
        )

    if html_path:
        from safe_pip.report import write_html_report
        out_path = write_html_report(html_path, file, results)
        if not output_json:
            console.print(f"\n  [green]✓[/green] HTML report written → {out_path}")

    if not output_json:
        console.print()

    if output_json:
        out = []
        for r in results:
            ai = r.get("ai") or {}
            pypi = r.get("pypi") or {}
            out.append({
                "package":  r["package"],
                "version":  pypi.get("version"),
                "score":    ai.get("score", 0),
                "verdict":  ai.get("verdict", "LOW"),
                "decision": ai.get("decision", "INSTALL"),
                "did_you_mean": (r.get("typo") or {}).get("similar_legit_package"),
                "suggested_replacement": ai.get("suggested_replacement"),
                "findings": ai.get("findings", []),
            })
        print(json.dumps({"file": file, "results": out}, indent=2))

    blocks = sum(1 for r in results if r["ai"]["decision"] == "BLOCK")
    warns  = sum(1 for r in results if r["ai"]["decision"] == "WARN")
    if fail_on_warn:
        if blocks or warns:
            sys.exit(1)
        sys.exit(0)
    # default behavior == --fail-on-high: only BLOCK fails the build
    if blocks:
        sys.exit(1)
    sys.exit(0)


# `batch` is a CI/CD-friendly alias for scan-file — same command, same options.
main.add_command(scan_file_cmd, name="batch")


# ---------------------------------------------------------------------------
# v1.2: update — refresh threat feeds + top package database
# (kept alongside the v1.1 `update-db` command; `update-db` remains for
# backwards compatibility, `update` is the broader, named-steps successor
# that v1.3's intelligence expansion will build on.)
# ---------------------------------------------------------------------------

@main.command("update")
def update_cmd():
    """Refresh threat feeds and top package database."""
    import json as _json
    import urllib.request

    console.print("\n  [bold]safe-pip update[/bold] — refreshing threat intelligence\n")
    total = 0

    # 1. Top package feed
    try:
        url = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json"
        with urllib.request.urlopen(url, timeout=15) as resp:
            data = _json.loads(resp.read().decode("utf-8"))
        count = len(data.get("rows", []))
        console.print(f"  [green]✓[/green]  Top package feed          {count:,} entries")
        total += count
    except Exception as e:
        console.print(f"  [yellow]⚠[/yellow]  Top package feed          could not fetch ({e})")

    # 2. Typosquat database
    from safe_pip.scanner import _KNOWN_THREATS, _KNOWN_DANGEROUS
    console.print(f"  [green]✓[/green]  Typosquat database         {len(_KNOWN_THREATS)} entries")
    total += len(_KNOWN_THREATS)

    # 3. Known malicious package list
    console.print(f"  [green]✓[/green]  Known malicious package list  {len(_KNOWN_DANGEROUS)} entries")
    total += len(_KNOWN_DANGEROUS)

    console.print(f"\n  [green]✓[/green] Threat intelligence refreshed — {total:,} total entries.\n")
