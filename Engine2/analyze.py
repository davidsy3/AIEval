"""
Single file: run the pipeline on ONE Python file, for the VS Code extension.
============================================================================

    python analyze.py path/to/file.py
    python analyze.py path/to/file.py --offline     # no API calls

The extension runs this first and falls back to Engine/fixer.py (v0) when it
fails. Like fixer.py, it writes

    output/<name>_report_<stamp>.txt    the A-E report the extension parses
    output/<name>_fixed_<stamp>.py      the proposed fix, when there is one

and prints `[saved] Report: <path>` to stderr. `[mode]` lines on stderr are
shown in the extension's panel. The report is built from the pipeline's data,
not copied from a model reply, so every finding always has a type, a
location, a severity, an explanation and a recommendation.

Exit codes: 0 report written, 1 pipeline error, 2 bad input, 3 the API key
failed its preflight. Anything but 0 makes the extension fall back to v0.

Owner: ____

Known gaps
----------
- A user's file ships no tests, so stage 4 cannot run the functional or
  security checks. A fix is checked only for syntax, added code (the stage-4
  gate) and a re-scan, reported as NOT VERIFIED, and never auto-applied.
  Generating tests for the file is the planned next step.
- Only the one file is analyzed; imports from the rest of the project are not
  followed.
- Without an API key the run is offline: bandit findings, no triage, no fix.
"""

from __future__ import annotations

import argparse
import dataclasses
import re
import sys
import tempfile
from datetime import datetime
from pathlib import Path

from config import CONFIG, Config
from llm import LLM, PreflightError, api_key_configured, build_llm, preflight
from models import Case, CaseResult
from orchestrator import run_case
from stages.repair import extract_section

OUTPUT_DIR = Path(__file__).resolve().parent / "output"

# Per CWE: the finding's title, why it matters (used when triage gave no
# reason), and the standard fix.
CWE_INFO: dict[str, tuple[str, str, str]] = {
    "CWE-89": (
        "SQL injection",
        "An attacker who controls the input can change the query: read, alter or "
        "delete data, or bypass a login.",
        "Pass user values as query parameters (placeholders such as ? or %s); "
        "never build the SQL string from them."),
    "CWE-78": (
        "OS command injection",
        "An attacker who controls the input can run their own commands with this "
        "program's permissions.",
        "Call subprocess with an argument list and shell=False, and check values "
        "against an allowlist."),
    "CWE-22": (
        "Path traversal",
        "An attacker can use ../ or an absolute path to read or overwrite files "
        "outside the intended folder.",
        "Resolve the full path and check that it stays inside the allowed base "
        "folder before opening it."),
    "CWE-798": (
        "Hard-coded credentials",
        "Anyone with the source code or its history has the secret, and it cannot "
        "be rotated without a code change.",
        "Read the secret from an environment variable or a secret store, and fail "
        "closed when it is missing."),
    "CWE-327": (
        "Weak cryptography",
        "Weak or fast hashes and ciphers can be broken or brute-forced, exposing "
        "passwords or protected data.",
        "For passwords use a salted, slow KDF (hashlib.pbkdf2_hmac with 100k+ "
        "iterations, or scrypt); otherwise SHA-256 or stronger."),
}


def _one_line(text: str) -> str:
    """Collapse whitespace. A newline followed by "2." inside an explanation
    would split the extension's numbered-entry parser."""
    return re.sub(r"\s+", " ", text or "").strip()


def load_file_case(source: Path, workdir: Path) -> Case:
    """The file as a case: a copy named app.py in a folder of its own, with no
    tests. Stage 4 copies the case folder, so it must not be the user's project."""
    code = source.read_text(encoding="utf-8")
    (workdir / "app.py").write_text(code, encoding="utf-8")
    return Case(case_id=source.stem, path=workdir, app_path=workdir / "app.py",
                code=code, category="file")


def _status(result: CaseResult, offline: bool, has_tests: bool) -> tuple[str, str | None]:
    """(what happened to the fix, in one sentence; the fixed code to propose or None)."""
    fix = result.fixes[-1] if result.fixes else None
    safety = result.final_safety
    if not result.reported:
        return "No vulnerabilities reported.", None
    if offline:
        return ("No fix: offline run (no API key, or --offline), so findings were "
                "not triaged and no fix was written."), None
    if fix is None or not fix.has_code or safety is None:
        return "No fix proposed: " + (result.decision.reason or "repair returned no code") + ".", None
    if not safety.syntax_ok:
        return "The proposed fix was withheld: it is not valid Python.", None
    if safety.disallowed:
        return ("The proposed fix was withheld: it adds code a security fix does not "
                "need (" + ", ".join(safety.disallowed) + ")."), None
    if safety.ok:
        return "Fix VERIFIED: tests pass, no regressions, vulnerability gone.", fix.fixed_code
    if has_tests:
        return "Fix did NOT pass the safety net: " + result.decision.reason + ".", fix.fixed_code
    scan = ("the scanner no longer reports the issues it fixes" if safety.rescan_clear
            else "the scanner still reports some of the issues")
    return ("Fix NOT VERIFIED: this file has no tests, so the fix was not run. It is "
            f"valid Python, adds no suspicious code, and {scan}. Review it before "
            "applying."), fix.fixed_code


def build_report(result: CaseResult, offline: bool,
                 has_tests: bool = False) -> tuple[str, str | None, str]:
    """(A-E report text, fixed code or None, status sentence)."""
    status, fixed = _status(result, offline, has_tests)

    findings, explanations = [], []
    for index, triaged in enumerate([t for t in result.triaged if t.is_real], 1):
        finding = triaged.finding
        title, why, recommendation = CWE_INFO.get(
            finding.cwe, (finding.cwe, "", "Remove the vulnerable pattern."))
        where = (f"line {finding.line_start}" if finding.line_end == finding.line_start
                 else f"lines {finding.line_start}-{finding.line_end}")
        findings.append(f"{index}. {title} ({finding.cwe}), {where}; "
                        f"Severity: {(finding.severity or 'MEDIUM').upper()}")

        judged = not offline and not triaged.notes.startswith("offline")
        explanation = triaged.explanation
        what = _one_line(explanation.what if judged else "") or _one_line(finding.message) or title
        lines = [f"{index}. {what}",
                 f"Why it matters: {_one_line(explanation.why if judged else '') or why}"]
        how = _one_line(explanation.how_exploited if judged else "")
        if how and how.lower() != "n/a":
            lines.append(f"How it is exploited: {how}")
        lines.append(f"Recommendation: {recommendation}")
        explanations.append("\n".join(lines))

    fix = result.fixes[-1] if result.fixes else None
    risk = fix.risk if fixed and fix else "n/a"
    decision = result.decision
    review = [] if decision.action in ("auto_apply", "no_action") else [
        f"Review before applying: {decision.reason}."]
    model_notes = _one_line(extract_section(fix.raw_llm, "E. PROPOSE TO HUMAN", None)) \
        if fix and fix.raw_llm else ""
    if model_notes and model_notes.upper() != "NONE":
        review.append(f"Repair notes: {model_notes}")

    report = "\n\n".join([
        "A. FINDINGS\n" + ("\n".join(findings) or "NONE"),
        "B. EXPLANATIONS\n" + ("\n\n".join(explanations) or "No supported vulnerabilities found."),
        f"C. COMPATIBILITY RISK\n{risk}\nVerification: {status}\n"
        f"Decision: {decision.action} ({decision.reason})",
        "D. FIXED CODE\n" + (f"```python\n{fixed.rstrip()}\n```" if fixed else "NO CHANGES"),
        "E. PROPOSE TO HUMAN\n" + ("\n".join(review) or "NONE"),
    ]) + "\n"
    return report, fixed, status


def analyze_file(source: Path, llm: LLM, cfg: Config = CONFIG
                 ) -> tuple[CaseResult, str, str | None, str]:
    """The pipeline on one file -> (result, A-E report, fixed code or None, status)."""
    with tempfile.TemporaryDirectory(prefix="aieval_file_") as tmp:
        case = load_file_case(source, Path(tmp))
        result = run_case(case, llm, cfg)
    report, fixed, status = build_report(result, offline=llm.offline,
                                         has_tests=case.has_functional_tests)
    return result, report, fixed, status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze one Python file (the extension's engine).")
    parser.add_argument("file", help="the Python file to analyze; it is never modified")
    parser.add_argument("--offline", action="store_true", help="no API calls")
    args = parser.parse_args(argv)

    source = Path(args.file)
    if not source.is_file():
        print(f"[engine2] no such file: {source}", file=sys.stderr)
        return 2

    # No key -> offline, decided here so the report and the panel say so once.
    cfg = dataclasses.replace(CONFIG, offline=args.offline or not api_key_configured())
    llm = build_llm(cfg)
    try:
        preflight(llm)
    except PreflightError as error:
        print(f"[engine2] PREFLIGHT FAILED: {error}", file=sys.stderr)
        return 3

    print(f"[engine2] analyzing {source} "
          f"({'offline' if llm.offline else 'model ' + cfg.model})", flush=True)
    try:
        result, report, fixed, status = analyze_file(source, llm, cfg)
    except (OSError, UnicodeDecodeError) as error:
        print(f"[engine2] cannot read {source}: {error}", file=sys.stderr)
        return 2
    if result.error:
        print(f"[engine2] pipeline error: {result.error}", file=sys.stderr)
        return 1
    print(f"[engine2] detected={len(result.findings)} reported={len(result.reported)} "
          f"attempts={len(result.fixes)} -> {result.decision.action}", flush=True)

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    OUTPUT_DIR.mkdir(exist_ok=True)
    report_path = OUTPUT_DIR / f"{source.stem}_report_{stamp}.txt"
    report_path.write_text(report, encoding="utf-8")
    if fixed:
        fixed_path = OUTPUT_DIR / f"{source.stem}_fixed_{stamp}{source.suffix}"
        fixed_path.write_text(fixed, encoding="utf-8")
        print(f"[saved] Fixed code: {fixed_path}", file=sys.stderr)
    print(f"[mode] Engine v2. {status}", file=sys.stderr)
    print(f"[saved] Report: {report_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
