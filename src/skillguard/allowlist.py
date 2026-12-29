"""SHA-256 whole-directory allowlist.

An entry pins every file (normalised relative POSIX path + SHA-256 + symlink targets) and a
root hash over that manifest. Any single-byte change, added file or removed file changes the
root hash and invalidates the entry.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ALLOWLIST_VERSION = 1
EXCLUDED_DIRS = {".git", "__pycache__"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo"}


def default_allowlist_path() -> Path:
    env = os.environ.get("SKILLGUARD_ALLOWLIST")
    if env:
        return Path(env).expanduser()
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "skillguard" / "allowlist.json"


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest(root: Path) -> dict[str, str]:
    root = root.resolve()
    files: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        for d in list(dirnames):
            dp = Path(dirpath) / d
            if dp.is_symlink():
                files[dp.relative_to(root).as_posix() + "/"] = "symlink:" + os.readlink(dp)
                dirnames.remove(d)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.suffix in EXCLUDED_SUFFIXES:
                continue
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                files[rel] = "symlink:" + os.readlink(p)
            elif p.is_file():
                files[rel] = _sha256_file(p)
    return dict(sorted(files.items()))


def root_hash(files: dict[str, str]) -> str:
    h = hashlib.sha256()
    for rel, digest in sorted(files.items()):
        h.update(rel.encode("utf-8") + b"\0" + digest.encode("ascii") + b"\n")
    return h.hexdigest()


def skill_name(root: Path) -> str | None:
    md = root / "SKILL.md"
    if not md.is_file():
        return None
    try:
        lines = md.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    if lines and lines[0].strip() == "---":
        for ln in lines[1:]:
            if ln.strip() == "---":
                break
            if ln.startswith("name:"):
                return ln.split(":", 1)[1].strip().strip("'\"") or None
    return None


def load(path: Path) -> dict:
    if not path.exists():
        return {"version": ALLOWLIST_VERSION, "entries": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    data.setdefault("entries", [])
    return data


def save(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".allowlist-", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def add(root: Path, path: Path, note: str = "") -> dict:
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(str(root))
    files = manifest(root)
    entry = {
        "id": root_hash(files)[:12],
        "path": str(root),
        "dirname": root.name,
        "skill_name": skill_name(root),
        "root_hash": root_hash(files),
        "file_count": len(files),
        "files": files,
        "note": note,
        "added_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
    }
    data = load(path)
    data["entries"] = [e for e in data["entries"] if e.get("path") != str(root)]
    data["entries"].append(entry)
    save(path, data)
    return entry


def remove(path: Path, ident: str) -> int:
    data = load(path)
    before = len(data["entries"])
    ident_resolved = str(Path(ident).expanduser().resolve()) if ("/" in ident or Path(ident).exists()) else ident
    data["entries"] = [e for e in data["entries"]
                       if not (e.get("id") == ident or e.get("path") == ident_resolved
                               or e.get("root_hash") == ident or e.get("dirname") == ident)]
    save(path, data)
    return before - len(data["entries"])


def diff(entry: dict, files: dict[str, str]) -> dict:
    old = entry.get("files", {})
    return {
        "modified": sorted(k for k in files if k in old and old[k] != files[k]),
        "added": sorted(k for k in files if k not in old),
        "removed": sorted(k for k in old if k not in files),
    }


def check(root: Path, path: Path) -> dict:
    """Return {'status': 'none'|'verified'|'mismatch', ...}."""
    root = root.resolve()
    data = load(path)
    entries = data["entries"]
    if not entries:
        return {"status": "none"}
    files = manifest(root)
    rh = root_hash(files)
    for e in entries:
        if e.get("root_hash") == rh:
            return {"status": "verified", "entry": e, "root_hash": rh}
    # identity: same resolved path, else same skill name / directory name
    name = skill_name(root)
    candidates = [e for e in entries if e.get("path") == str(root)]
    if not candidates:
        candidates = [e for e in entries if (name and e.get("skill_name") == name) or e.get("dirname") == root.name]
    if not candidates:
        return {"status": "none", "root_hash": rh}
    e = candidates[0]
    return {"status": "mismatch", "entry": e, "root_hash": rh, "diff": diff(e, files)}
