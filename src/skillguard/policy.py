"""Strict gate policy.

Default ``--fail-on HIGH``: any HIGH or CRITICAL finding (native SkillSpector or
skillguard) blocks, regardless of SkillSpector's own score or recommendation.
Only MEDIUM/LOW findings -> CAUTION (exit 0). No findings -> PASS (exit 0).
"""
from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
FAIL_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

PASS = "PASS"
CAUTION = "CAUTION"
BLOCKED = "BLOCKED"
ALLOWLISTED = "ALLOWLISTED (VERIFIED)"
MISMATCH = "ALLOWLIST MISMATCH (TAMPERED/UPDATED)"


def _rank(sev: str) -> int:
    return SEVERITY_ORDER.get(str(sev).upper(), 1)


@dataclass
class Decision:
    verdict: str
    exit_code: int
    gate_verdict: str  # verdict from findings alone, before allowlist
    max_severity: str | None
    reason: str


def gate(severities: list[str], fail_on: str = "HIGH") -> tuple[str, int, str | None]:
    fail_on = fail_on.upper()
    if fail_on not in FAIL_LEVELS:
        raise ValueError(f"invalid fail-on level: {fail_on}")
    if not severities:
        return PASS, 0, None
    top = max(severities, key=_rank).upper()
    if _rank(top) >= _rank(fail_on):
        return BLOCKED, 1, top
    return CAUTION, 0, top


def decide(severities: list[str], fail_on: str = "HIGH", allowlist_status: str = "none") -> Decision:
    """allowlist_status: 'none' | 'verified' | 'mismatch'."""
    g, code, top = gate(severities, fail_on)
    if allowlist_status == "verified":
        return Decision(ALLOWLISTED, 0, g, top,
                        "directory matches an allowlist entry byte-for-byte; findings kept for audit")
    if allowlist_status == "mismatch":
        # Content changed since human review: the allowlist no longer applies, so block
        # until the new content is re-reviewed, even if findings alone are below threshold.
        return Decision(BLOCKED, 1, g, top,
                        f"{MISMATCH}: content differs from the reviewed allowlist entry; re-review required")
    reason = {
        BLOCKED: f"at least one finding at or above {fail_on.upper()}",
        CAUTION: "only findings below the fail-on threshold",
        PASS: "no findings",
    }[g]
    return Decision(g, code, g, top, reason)
