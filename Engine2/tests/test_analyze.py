"""analyze.py tests: Engine2 on one file, the way the VS Code extension runs it."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import analyze
from config import Config
from stages.repair import NO_FIX
from fakes import FIXED_APP, SYNTAX_ERROR_APP, VULNERABLE_APP, FakeLLM

REAL = ("VERDICT: VULNERABLE\nWHAT: The name is put into the SQL string.\n"
        "WHY: Any row can be read.\nEXPLOIT: x' OR '1'='1")


def fix_report(code, risk="Low", notes="NONE"):
    body = f"```python\n{code}```" if code else NO_FIX
    return (f"A. FINDINGS\n1. CWE-89 line 20\n\nB. EXPLANATIONS\nbound it\n\n"
            f"C. COMPATIBILITY RISK\n{risk}\n\nD. FIXED CODE\n{body}\n\n"
            f"E. PROPOSE TO HUMAN\n{notes}")


def model(triage=REAL, fix=FIXED_APP):
    """Triage judges all of a file's findings in one call: one FINDING block each."""
    def reply(system, user):
        count = user.count("FINDING TO JUDGE")
        if count:
            return "\n\n".join(f"FINDING {n}\n{triage}" for n in range(1, count + 1))
        return fix_report(fix)
    return FakeLLM(reply)


def user_file(tmp_path, code=VULNERABLE_APP):
    path = tmp_path / "project" / "store.py"
    path.parent.mkdir()
    path.write_text(code, encoding="utf-8")
    return path


def sections(report):
    parts = re.split(r"^([A-E])\. [A-Z ]+$", report, flags=re.M)
    return {parts[i]: parts[i + 1].strip() for i in range(1, len(parts), 2)}


# --- the report --------------------------------------------------------------

def test_every_finding_has_type_location_severity_explanation_and_fix(tmp_path):
    result, report, fixed, status = analyze.analyze_file(user_file(tmp_path), model(), Config())
    s = sections(report)
    entries = s["A"].splitlines()
    assert len(entries) == len(result.reported) > 0
    for index, entry in enumerate(entries, 1):
        assert re.match(rf"{index}\. SQL injection \(CWE-89\), lines? \d+(-\d+)?; "
                        r"Severity: (LOW|MEDIUM|HIGH)$", entry), entry
    explanations = s["B"].split("\n\n")
    assert len(explanations) == len(entries)
    for text in explanations:
        assert "Why it matters:" in text and "Recommendation:" in text
    assert "The name is put into the SQL string." in s["B"]
    assert fixed == FIXED_APP and FIXED_APP.strip() in s["D"]
    assert "NOT VERIFIED" in status and "Review before applying" in s["E"]


def test_the_users_file_is_never_modified(tmp_path):
    path = user_file(tmp_path)
    analyze.analyze_file(path, model(), Config())
    assert path.read_text(encoding="utf-8") == VULNERABLE_APP
    assert sorted(p.name for p in path.parent.iterdir()) == ["store.py"]


def test_a_numbered_list_in_an_explanation_cannot_split_the_entries(tmp_path):
    triage = ("VERDICT: VULNERABLE\nWHAT: Two steps:\n1. name goes in\n2. query runs\n"
              "WHY: data leaks\nEXPLOIT: x' OR '1'='1")
    _, report, _, _ = analyze.analyze_file(user_file(tmp_path), model(triage=triage), Config())
    b = sections(report)["B"]
    assert not re.search(r"\n\s*\d+[.)]\s+(name|query)", b)
    assert "Two steps: 1. name goes in 2. query runs" in b


def test_a_triage_reply_with_no_explanation_still_gets_one(tmp_path):
    """The live run's missing explanations (case 08): fall back, never leave it empty."""
    _, report, _, _ = analyze.analyze_file(
        user_file(tmp_path), model(triage="VULNERABLE, probably."), Config())
    for text in sections(report)["B"].split("\n\n"):
        what = text.splitlines()[0]
        assert re.match(r"\d+\. \S", what) and "Why it matters: " in text


def test_a_clean_file_reports_none(tmp_path):
    clean = "def add(a, b):\n    return a + b\n"
    result, report, fixed, status = analyze.analyze_file(user_file(tmp_path, clean), model(), Config())
    assert sections(report)["A"] == "NONE" and fixed is None
    assert result.decision.action == "no_action"


# --- what happens to the fix -------------------------------------------------

def test_without_tests_the_fix_is_tried_once_and_never_auto_applied(tmp_path):
    result, _, _, _ = analyze.analyze_file(user_file(tmp_path), model(), Config())
    assert len(result.fixes) == 1                    # no pointless retries
    assert result.decision.action == "propose_to_human"
    assert "no functional tests" in result.decision.reason


def test_a_fix_that_does_not_parse_is_retried_and_then_withheld(tmp_path):
    result, report, fixed, status = analyze.analyze_file(
        user_file(tmp_path), model(fix=SYNTAX_ERROR_APP), Config())
    assert len(result.fixes) == 3                    # repair CAN act on a syntax error
    assert fixed is None and sections(report)["D"] == "NO CHANGES"
    assert "not valid Python" in status


def test_a_fix_that_adds_suspicious_code_is_withheld(tmp_path):
    sneaky = FIXED_APP + "\nimport atexit\n"
    _, report, fixed, status = analyze.analyze_file(
        user_file(tmp_path), model(fix=sneaky), Config())
    assert fixed is None and "import atexit" in status
    assert "import atexit" not in sections(report)["D"]


def test_no_fix_possible_is_reported_without_code(tmp_path):
    _, report, fixed, status = analyze.analyze_file(
        user_file(tmp_path), model(fix=None), Config())
    assert fixed is None and status.startswith("No fix proposed")


# --- the command line the extension runs ---------------------------------------

def test_offline_run_writes_findings_and_no_fix(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(analyze, "OUTPUT_DIR", tmp_path / "out")
    monkeypatch.setattr(analyze, "api_key_configured", lambda: False)   # never load a real key
    assert analyze.main([str(user_file(tmp_path)), "--offline"]) == 0
    err = capsys.readouterr().err
    report_path = Path(re.search(r"^\[saved\] Report: (.+)$", err, re.M).group(1))
    assert report_path.parent == tmp_path / "out"
    s = sections(report_path.read_text(encoding="utf-8"))
    assert "(CWE-89)" in s["A"] and s["D"] == "NO CHANGES"
    assert "Offline mode" not in s["B"]              # the canned triage text is not shown
    assert re.search(r"^\[mode\] Engine v2\. No fix: offline run", err, re.M)
    assert "[warning]" not in err                    # the extension rejects reports with it


def test_a_missing_file_is_exit_2(tmp_path, monkeypatch):
    monkeypatch.setattr(analyze, "api_key_configured", lambda: False)
    assert analyze.main([str(tmp_path / "nope.py"), "--offline"]) == 2


# --- the extension can read it -------------------------------------------------

EXTENSION_OUT = Path(__file__).resolve().parents[2] / "out" / "webview.js"


@pytest.mark.skipif(not (shutil.which("node") and EXTENSION_OUT.is_file()),
                    reason="needs node and a compiled extension (npm run compile)")
def test_the_extensions_parser_reads_every_field(tmp_path):
    result, report, _, _ = analyze.analyze_file(user_file(tmp_path), model(), Config())
    script = ("const {parseFindings} = require(process.argv[1]);"
              "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>"
              "console.log(JSON.stringify(parseFindings(s,'store.py'))));")
    out = subprocess.run(["node", "-e", script, str(EXTENSION_OUT)], input=report,
                         capture_output=True, text=True, encoding="utf-8", check=True)
    findings = json.loads(out.stdout)
    assert len(findings) == len(result.reported)
    for parsed, finding in zip(findings, result.reported):
        assert parsed["type"].startswith("SQL injection (CWE-89)")
        assert parsed["line"] == finding.line_start
        assert parsed["severity"] in ("LOW", "MEDIUM", "HIGH")
        assert "Why it matters:" in parsed["description"]
        assert parsed["recommendation"].startswith("Pass user values as query parameters")
