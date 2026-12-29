# Changelog

All notable changes to this project are documented in this file.
The project follows [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-29

### Added

- Initial release as the PyPI distribution `skillspector-guard`, providing the `skillguard` command.
- Integration with NVIDIA SkillSpector 2.14.0 or later, retaining its findings. Static analysis is the default; `--llm` enables SkillSpector's optional LLM analysis.
- Strict severity gate: any HIGH or CRITICAL finding blocks by default, independently of SkillSpector's aggregate score. Configurable with `--fail-on`.
- Chinese and English detection of concealed sensitive-data access or transfer (`SG-IND1`) and instructions to follow remote content (`SG-REM1`).
- Python AST constant folding to inspect assembled or encoded strings (`SG-AST1`).
- SHA-256 allowlist for reviewed skill directories, which blocks changed, added, or removed files until the skill is reviewed again.
- Terminal, JSON, and Markdown reports.
- English and Chinese documentation, continuous integration, and a trusted publishing workflow.
