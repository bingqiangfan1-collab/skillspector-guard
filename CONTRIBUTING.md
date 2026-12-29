# Contributing

## Development setup

Use Python 3.12 or 3.13.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
```

On Windows, activate the environment with `.venv\Scripts\activate`. If your environment was created without pip, use `uv pip install --python .venv/bin/python -e ".[dev]"`.

## Tests and linting

```bash
python -m pytest -q
ruff check src tests
```

CI runs these checks on Python 3.12 and 3.13. Do not execute sample scripts from untrusted skills. Add new detection rules with both a positive test and a benign counterexample, and use reserved domains such as `example.invalid` in test data.

## Building and verifying distributions

```bash
bash scripts/verify-release.sh
```

The script runs the tests and linter, builds a wheel and a source distribution, checks both with twine, and installs the wheel into a temporary virtual environment to verify the CLI. Logs and artifacts are stored in `release-verification/`, which Git ignores.

## Pull requests

- Keep changes focused and explain the behavior they change.
- Add or update tests for detection, policy, and allowlist changes.
- Update both `README.md` and `README.zh-CN.md` when user-facing behavior changes.
- Update `CHANGELOG.md` for user-visible changes.
- Do not commit local allowlists, credentials, benchmark copies, or build artifacts.

By contributing, you agree that your contributions are licensed under the Apache License 2.0.

## Releasing

1. Replace `bingqiangfan1-collab` in `pyproject.toml` with the GitHub owner. Keep the version in `pyproject.toml` and `src/skillguard/__init__.py` identical, and update `CHANGELOG.md`.
2. Push the `main` branch to GitHub. In GitHub, create an environment named `pypi` and restrict it to `v*` tags if desired.
3. On PyPI, add a pending GitHub trusted publisher at https://pypi.org/manage/account/publishing/ with:
   - PyPI project name: `skillspector-guard`
   - Owner and repository: your GitHub owner and `skillguard`
   - Workflow name: `publish.yml`
   - Environment name: `pypi`
4. Tag the release commit and push the tag:

```bash
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```

The workflow runs tests, verifies the tag and repository metadata, builds and checks the distributions, publishes them to PyPI using OIDC, and then creates a GitHub Release with the same files attached. No PyPI API token is required.
