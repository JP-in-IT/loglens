# Changelog

All notable changes to LogLens are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-15

### Added
- Honeytoken detection: `honeytoken_user` (decoy SSH accounts) and `honeytoken_path` (decoy URLs), set with `--honeytoken` or `--honeytokens-file`.
- `--version` flag.
- CodeQL scanning, Ruff linting, and Dependabot updates in CI.

### Changed
- Tests run on Python 3.10 through 3.13.
- Ruff now targets Python 3.10 to match `requires-python`.

## [0.1.0]

### Added
- SSH auth log rules: brute force, user enumeration, success after failures.
- Web access log rules: SQL injection, path traversal, XSS, sensitive file probes, 4xx error bursts, scanner user agents.
- MITRE ATT&CK mapping, text and JSON output, severity filtering, and exit codes for scripting.
- Parser hardening against IP spoofing, ReDoS, terminal injection, and encoding evasion.
