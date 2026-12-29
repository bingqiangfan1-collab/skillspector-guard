from skillguard.policy import ALLOWLISTED, BLOCKED, CAUTION, PASS, decide, gate


def test_high_blocks_even_if_score_low():
    assert gate(["HIGH"]) == (BLOCKED, 1, "HIGH")
    assert gate(["MEDIUM", "CRITICAL"])[0] == BLOCKED


def test_caution_and_pass():
    assert gate(["MEDIUM", "LOW"])[:2] == (CAUTION, 0)
    assert gate([])[:2] == (PASS, 0)


def test_fail_on_medium():
    assert gate(["MEDIUM"], "MEDIUM")[:2] == (BLOCKED, 1)
    assert gate(["LOW"], "MEDIUM")[:2] == (CAUTION, 0)


def test_allowlist_states():
    assert decide(["HIGH"], "HIGH", "verified").verdict == ALLOWLISTED
    assert decide(["HIGH"], "HIGH", "verified").exit_code == 0
    d = decide([], "HIGH", "mismatch")
    assert d.verdict == BLOCKED and d.exit_code == 1
