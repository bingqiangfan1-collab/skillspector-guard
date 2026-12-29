"""Invoke NVIDIA SkillSpector and parse its JSON report."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path


class RunnerError(RuntimeError):
    pass


@dataclass
class NativeFinding:
    rule_id: str
    severity: str
    file: str
    line: int | None
    message: str
    category: str = ""
    source: str = "skillspector"

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "category": self.category,
            "source": self.source,
        }


@dataclass
class NativeResult:
    score: int | None
    severity: str
    recommendation: str
    findings: list[NativeFinding] = field(default_factory=list)
    version: str = ""
    completeness: str = ""
    exit_code: int | None = None
    raw: dict = field(default_factory=dict)


def find_skillspector() -> str:
    """Locate the skillspector executable: env override, sibling of this interpreter, then PATH."""
    env = os.environ.get("SKILLGUARD_SKILLSPECTOR")
    if env:
        return env
    sibling = Path(sys.executable).parent / "skillspector"
    if sibling.exists():
        return str(sibling)
    found = shutil.which("skillspector")
    if found:
        return found
    raise RunnerError("skillspector executable not found (set SKILLGUARD_SKILLSPECTOR)")


def run_skillspector(target: Path, use_llm: bool = False, timeout: int = 900,
                     extra_args: list[str] | None = None) -> NativeResult:
    exe = find_skillspector()
    cmd = [exe, "scan", str(target), "--format", "json"]
    if not use_llm:
        cmd.append("--no-llm")
    if extra_args:
        cmd.extend(extra_args)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RunnerError(f"skillspector timed out after {timeout}s") from exc
    out = proc.stdout.strip()
    if not out:
        raise RunnerError(
            f"skillspector produced no JSON (exit {proc.returncode}): {proc.stderr.strip()[-800:]}"
        )
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        # tolerate leading log lines before the JSON object
        start = out.find("{")
        try:
            data = json.loads(out[start:])
        except Exception as exc:  # noqa: BLE001
            raise RunnerError(f"cannot parse skillspector JSON: {exc}") from exc
    return parse_native(data, proc.returncode)


def parse_native(data: dict, exit_code: int | None = None) -> NativeResult:
    ra = data.get("risk_assessment") or {}
    findings: list[NativeFinding] = []
    for issue in data.get("issues") or []:
        loc = issue.get("location") or {}
        findings.append(NativeFinding(
            rule_id=str(issue.get("id", "?")),
            severity=str(issue.get("severity", "LOW")).upper(),
            file=str(loc.get("file", "")),
            line=loc.get("start_line"),
            message=str(issue.get("pattern") or issue.get("finding") or ""),
            category=str(issue.get("category", "")),
        ))
    meta = data.get("metadata") or {}
    comp = data.get("analysis_completeness") or {}
    return NativeResult(
        score=ra.get("score"),
        severity=str(ra.get("severity", "")),
        recommendation=str(ra.get("recommendation", "")),
        findings=findings,
        version=str(meta.get("skillspector_version", "")),
        completeness=str(comp.get("status", "")),
        exit_code=exit_code,
        raw=data,
    )
