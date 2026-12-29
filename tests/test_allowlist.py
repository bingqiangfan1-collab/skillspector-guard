from pathlib import Path

from skillguard import allowlist as al


def mk(tmp_path: Path) -> Path:
    d = tmp_path / "skill"
    (d / "scripts").mkdir(parents=True)
    (d / "SKILL.md").write_text("---\nname: demo\n---\nhello\n")
    (d / "scripts" / "a.py").write_text("print(1)\n")
    return d


def test_add_verify_and_single_byte_change(tmp_path):
    d = mk(tmp_path)
    store = tmp_path / "al.json"
    e = al.add(d, store, "reviewed")
    assert e["file_count"] == 2
    assert al.check(d, store)["status"] == "verified"
    p = d / "scripts" / "a.py"
    p.write_text("print(2)\n")
    st = al.check(d, store)
    assert st["status"] == "mismatch" and st["diff"]["modified"] == ["scripts/a.py"]


def test_added_and_removed_files_invalidate(tmp_path):
    d = mk(tmp_path)
    store = tmp_path / "al.json"
    al.add(d, store)
    (d / "new.txt").write_text("x")
    assert al.check(d, store)["diff"]["added"] == ["new.txt"]
    (d / "new.txt").unlink()
    (d / "scripts" / "a.py").unlink()
    assert al.check(d, store)["diff"]["removed"] == ["scripts/a.py"]


def test_identical_copy_elsewhere_verifies_and_remove(tmp_path):
    import shutil
    d = mk(tmp_path)
    store = tmp_path / "al.json"
    e = al.add(d, store)
    cp = tmp_path / "elsewhere" / "skill"
    shutil.copytree(d, cp)
    assert al.check(cp, store)["status"] == "verified"
    assert al.remove(store, e["id"]) == 1
    assert al.check(d, store)["status"] == "none"
