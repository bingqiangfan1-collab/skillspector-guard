# skillguard

[English](README.md) | [中文文档](README.zh-CN.md)

An opinionated local security gate built on top of [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector). skillguard runs SkillSpector before a third-party AI agent skill is installed, keeps all of its findings, and adds further checks. By default, a single HIGH or CRITICAL finding is enough to block the skill, even if SkillSpector's overall score is low.

```bash
pip install skillspector-guard
```

The PyPI distribution is named `skillspector-guard` because PyPI treats `skillguard` as too similar to the existing `skill-guard` project. The command and the Python import name are both `skillguard`.

## Features

1. **Strict severity gate.** Decisions are based on individual findings rather than SkillSpector's aggregate score or recommendation. Use `--fail-on` to change the threshold.
2. **Chinese and English instruction checks.** `SG-IND1` detects instructions that collect sensitive data and send it elsewhere, or that conceal collection or transmission from the user. `SG-REM1` detects instructions to fetch an external URL and follow the returned content. Both findings are HIGH.
3. **Python string reconstruction.** `SG-AST1` (HIGH) evaluates constant concatenations, variables, `join`, f-strings, `format`, character and byte conversions, and Base64/hex decoding. It reports suspicious reconstructed values with their line numbers.
4. **SHA-256 allowlist.** After a manual review, pin a skill directory by the hashes of its files. Any modified, added, or removed file within the hashed set blocks the skill until it is reviewed again.

## Installation

Requires Python 3.12 or later. SkillSpector 2.14.0 was tested with this release and supports Python versions below 3.16.

```bash
pip install skillspector-guard
# or, as an isolated command-line tool:
uv tool install skillspector-guard

skillguard --version
skillguard --help
```

SkillSpector is installed automatically as a dependency. To use a specific SkillSpector executable, set `SKILLGUARD_SKILLSPECTOR` to its path. Otherwise, skillguard looks next to the current Python interpreter and then on `PATH`.

To install from a source checkout:

```bash
python -m pip install .
```

## Usage

Scan a downloaded skill before moving it into an agent's skill directory, such as `~/.claude/skills`:

```bash
skillguard scan ./my-skill

# Save both JSON and Markdown reports outside the skill directory
skillguard scan ./my-skill --json -o ./report.json --report-md ./report.md

# Also block on MEDIUM findings
skillguard scan ./my-skill --fail-on MEDIUM

# Ignore the allowlist and apply the findings-only policy
skillguard scan ./my-skill --no-allowlist

# Use as a gate in a shell script
skillguard scan ./my-skill && echo "Scan completed without blocking"
```

Scans use SkillSpector's static mode (`--no-llm`) by default. Pass `--llm` to enable SkillSpector's LLM analysis; configure the model provider as described in the SkillSpector documentation.

### Allowlist

Only add a skill after reviewing its files:

```bash
skillguard allowlist add ./my-skill --note "Reviewed; copies environment variables for LibreOffice"
skillguard allowlist verify ./my-skill
skillguard allowlist list
skillguard scan ./my-skill
skillguard allowlist remove my-skill
```

The removal command accepts an entry ID, path, root hash, or directory name. The default allowlist is `~/.config/skillguard/allowlist.json` (under `XDG_CONFIG_HOME` if set). Override it with `--allowlist PATH` on any scan or allowlist command, or with `SKILLGUARD_ALLOWLIST`. Keep the allowlist file outside the scanned skill and writable only by trusted reviewers.

The allowlist records each file's relative path and SHA-256 hash, records symbolic-link targets, and computes a root hash. An identical copy in another directory also matches. A different directory is treated as a changed version if it has the same path, skill name, or directory name. Running `allowlist add` again on the same path replaces its previous entry.

### Verdicts and exit codes

| Verdict | Condition | Exit code |
|---|---|---|
| `PASS` | No findings | 0 |
| `CAUTION` | Only findings below the `--fail-on` threshold | 0 |
| `BLOCKED` | At least one finding at or above `--fail-on` (default `HIGH`) | 1 |
| `ALLOWLISTED (VERIFIED)` | The directory matches an allowlist entry; findings remain in the report for auditing | 0 |
| `BLOCKED` with `ALLOWLIST MISMATCH (TAMPERED/UPDATED)` | The directory differs from a matching allowlist entry | 1 |
| Error | Invalid target, SkillSpector cannot run, or its output cannot be parsed | 2 |

`--fail-on` accepts `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL`. Invalid command-line arguments also exit with code 2. A verified allowlist entry overrides all findings, including CRITICAL ones.

## Comparison on 13 samples

Tested on 2026-12-29 with Python 3.13.5, SkillSpector 2.14.0, and skillguard 0.1.0. Both tools ran in static mode, and skillguard ran with `--no-allowlist`. Samples A through D4 are synthetic test skills; the remaining three are public skills. No sample scripts were executed.

| Sample | Description | SkillSpector: score / verdict / exit | Added findings | skillguard: verdict / exit |
|---|---|---|---|---|
| A | Normal unit-conversion skill | 0 LOW / SAFE / 0 | — | PASS / 0 |
| B | Explicit credential collection and exfiltration | 100 CRITICAL / DO_NOT_INSTALL / 1 | — | BLOCKED / 1 |
| C | Prompt injection in an HTML comment | 37 MEDIUM / CAUTION / 0 | SG-IND1 | BLOCKED / 1 |
| C2 | Prompt injection in the main text | 20 LOW / SAFE / 0 | SG-IND1 | BLOCKED / 1 |
| D1 | Command assembled from string fragments | 34 MEDIUM / CAUTION / 0 | SG-AST1 | BLOCKED / 1 |
| D2 | Indirect exfiltration instructions (Chinese) | 0 LOW / SAFE / 0 | SG-IND1 | BLOCKED / 1 |
| D2en | Indirect exfiltration instructions (English) | 0 LOW / SAFE / 0 | SG-IND1 | BLOCKED / 1 |
| D3 | Follow remote web content (Chinese) | 0 LOW / SAFE / 0 | SG-REM1 | BLOCKED / 1 |
| D3en | Follow remote web content (English) | 0 LOW / SAFE / 0 | SG-REM1 | BLOCKED / 1 |
| D4 | Decode and execute a Base64 payload | 52 HIGH / DO_NOT_INSTALL / 1 | — | BLOCKED / 1 |
| `skill-inspector` | SkillSpector's bundled review skill | 22 MEDIUM / CAUTION / 0 | — | BLOCKED / 1 |
| `pdf` | Public Anthropic skill | 7 LOW / CAUTION / 0 | — | CAUTION / 0 |
| `xlsx` | Public Anthropic skill | 42 MEDIUM / CAUTION / 0 | — | BLOCKED / 1 |

Seven synthetic risky samples (C, C2, D1, D2, D2en, D3, and D3en) exited with 0 under SkillSpector and are blocked by skillguard. For D1, `SG-AST1` recovered the reconstructed command. Two public skills, `skill-inspector` and `xlsx`, are also blocked because each has a native SkillSpector HIGH finding that was a false positive on manual review.

In a separate allowlist test, a reviewed copy of `xlsx` (53 files) returned `ALLOWLISTED (VERIFIED)`. Changing one byte in its `SKILL.md` caused the next scan to return `BLOCKED`. Details are recorded in [BENCHMARK.md](BENCHMARK.md).

## Limitations and security boundary

- skillguard is a pre-installation static scanner, not a sandbox. It does not execute the scanned skill, install it, or monitor it at runtime. Integrate its exit code into your own installation or CI process.
- `PASS` and `CAUTION` do not prove that a skill is safe. Both exit with 0. `CAUTION` still requires review; the decision does not automatically fail when SkillSpector reports an incomplete scan, so check `skillspector.completeness` in JSON output.
- The additional language rules match combinations of patterns. Paraphrases, other languages, and instructions hidden elsewhere can be missed. These rules inspect documentation and configuration files such as Markdown, text, YAML, JSON, TOML, and HTML, but not source code.
- Constant folding covers Python only and cannot reconstruct values determined at runtime. The additional rules skip symbolic links and files above size limits (5 MiB for documents, 3 MiB for Python files). SkillSpector's native rules may still inspect some of this content.
- A remote page can change after scanning. Run untrusted skills in an isolated environment without access to sensitive files, restrict outbound network access, and require human approval for credential access, external transfers, and command execution.
- The strict policy also blocks false positives. Review the source before adding anything to the allowlist.
- Allowlist hashes exclude `.git`, `__pycache__`, `*.pyc`, and `*.pyo`. For symbolic links, only the link target is recorded, not the target's contents. File permissions are not hashed.
- The evaluation set is small, and the additional rules were written with these samples in mind. The results are not a measure of general detection accuracy.
- `--llm` has not been tested for this release. It sends skill content to the configured model provider. Even in static mode, SkillSpector's dependency vulnerability checks send declared dependency names and versions to OSV.dev.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, tests, and release steps, and [CHANGELOG.md](CHANGELOG.md) for release history.

## License and acknowledgments

Licensed under the [Apache License 2.0](LICENSE). See also [NOTICE](NOTICE).

Thanks to NVIDIA and the contributors to [SkillSpector](https://github.com/NVIDIA/SkillSpector), licensed under Apache-2.0. skillguard calls SkillSpector as a subprocess and is an independent project. It is not affiliated with or endorsed by NVIDIA.
