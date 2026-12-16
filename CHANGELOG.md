# Changelog

This record distinguishes published releases from private candidates. See the [release evidence](doc/contributing.html#public-release) and [security analysis](doc/openssf-compliance.html). This file is not release authorization.

## Unreleased — Toolkit 0.1.1 corrective candidate

### Security and reliability

- Corrected pathological processing of supported Yarn Modern and pnpm lockfiles (SA-2026-12-15-01).
- Bounded npm workspace normalization and graph traversal (CR-01).
- Applied an isolated inventory worker and incomplete-result propagation to policy gates.
- Revised worker startup/cancellation after RV-01; the complementary six-environment experiment recorded no aborts in 7,230 executions, including incomplete outcomes. This is bounded evidence, not a proof of elimination.
- Added double reads and source/directory revalidation to reduce CWE-367 exposure. Concurrent writes can still invalidate report integrity; use a stable isolated snapshot.
- The Runtime remains 0.1.0. No corrected Toolkit package has been published.

### Validation and limitations

Candidate identity: `8b43f636bbb62d87e26b28c8bf6fdf09935290a3`. [CI #1769](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49709892737) passed 17 jobs; the separate CodeQL check remained failing. Severity and residual risk dispositions, final evidence and publication approval remain pending. OpenSSF research branches are not part of this candidate.

## 0.1.0 — 2026-12-14 — Research Preview

### Added

- Toolkit: bounded cryptographic discovery, versioned policy evaluation, inventory, CBOM, assisted migration planning, local MCP and research tools.
- Independent Runtime: native provider-based cryptographic execution, without external npm dependencies.

### Security and limitations

- Experimental and unaudited; historical limitations L01–L07 apply.
- Subsequently identified Toolkit availability findings SA-2026-12-15-01 and CR-01 remain relevant to the published version; avoid untrusted projects without an external process deadline.
- Published archive hashes and maintainer-run installation evidence are recorded in the [public release documentation](doc/contributing.html#public-release). No maintainer signature or independent audit is asserted.
