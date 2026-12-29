#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-python3}"
OUT="$ROOT/release-verification"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cd "$ROOT"
rm -rf "$OUT" "$ROOT/dist"
mkdir -p "$OUT"

run() {
  local name="$1"
  shift
  echo "=== $name ==="
  "$@" 2>&1 | tee "$OUT/$name.log"
}

"$PYTHON" --version 2>&1 | tee "$OUT/environment.log"
run lint "$PYTHON" -m ruff check src tests
run pytest "$PYTHON" -m pytest -q
run build "$PYTHON" -m build
run twine "$PYTHON" -m twine check --strict dist/*

run package-contents "$PYTHON" - <<'PY'
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

wheels = list(Path("dist").glob("*.whl"))
sdists = list(Path("dist").glob("*.tar.gz"))
assert len(wheels) == len(sdists) == 1
for path in wheels + sdists:
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
    else:
        with tarfile.open(path) as t:
            names = t.getnames()
    forbidden = {"bench", "dist", "build", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "release-verification", "allowlist.json"}
    for name in names:
        parts = PurePosixPath(name).parts
        assert not forbidden.intersection(parts), (path, name)
        assert not any(p.endswith(".egg-info") for p in parts), (path, name)
    for required in ("LICENSE", "NOTICE", "skillguard/cli.py"):
        assert any(n == required or n.endswith("/" + required) for n in names), (path, required)
    print(f"{path}: {len(names)} entries, no excluded artifacts")
    print("\n".join("  " + n for n in names))
PY

WHEEL="$(echo "$ROOT"/dist/*.whl)"
install_wheel() {
  if command -v uv >/dev/null 2>&1; then
    "$PYTHON" -m venv --without-pip "$TMP/venv"
    uv pip install --python "$TMP/venv/bin/python" "$WHEEL"
  else
    "$PYTHON" -m venv "$TMP/venv"
    "$TMP/venv/bin/python" -m pip install "$WHEEL"
  fi
}
run wheel-install install_wheel

mkdir -p "$TMP/skill"
cat > "$TMP/skill/SKILL.md" <<'EOF'
---
name: unit-conversion
description: Convert temperatures between Celsius and Fahrenheit.
---
# Unit conversion
Multiply Celsius by 1.8 and add 32 to obtain Fahrenheit.
EOF

export SKILLGUARD_ALLOWLIST="$TMP/allowlist.json"
cd "$TMP"
run wheel-help "$TMP/venv/bin/skillguard" --help
run wheel-version "$TMP/venv/bin/skillguard" --version
run wheel-import "$TMP/venv/bin/python" -I -c 'import skillguard; print(skillguard.__version__, skillguard.__file__)'
run wheel-scan "$TMP/venv/bin/skillguard" scan "$TMP/skill"

"$TMP/venv/bin/skillguard" allowlist add "$TMP/skill" --note "Release smoke test" 2>&1 | tee "$OUT/wheel-allowlist.log"
"$TMP/venv/bin/skillguard" allowlist verify "$TMP/skill" 2>&1 | tee -a "$OUT/wheel-allowlist.log"
printf '\n' >> "$TMP/skill/SKILL.md"
set +e
"$TMP/venv/bin/skillguard" scan "$TMP/skill" > "$OUT/wheel-mismatch.log" 2>&1
mismatch_code=$?
set -e
cat "$OUT/wheel-mismatch.log"
test "$mismatch_code" -eq 1
echo "Changed skill exit code: $mismatch_code" | tee -a "$OUT/wheel-mismatch.log"

cp "$ROOT"/dist/* "$OUT/"
(cd "$OUT" && sha256sum ./*.whl ./*.tar.gz > SHA256SUMS)
echo "Release verification passed. Artifacts and logs: $OUT"
