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

The frozen corrective candidate `715964e4444af4b32afa0cfe99262023a49653d9` passed [CI #1802](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49915646415) (18/18), Website #131, CodeQL #74, Semgrep #73 and the corrected WebKitGTK portal gate. Earlier CI #1769 passed 17 jobs while a separate CodeQL check remained failing. The current candidate is private and not yet integrated. Residual risk, human review and release authorization remain pending. The Level 2 documentation follow-up is separate from the frozen package identity.

## 0.1.0 — 2026-12-14 — Research Preview

Retrospective release notes, linked to the exact original public archive identities in [public release evidence](doc/contributing.html#public-release). No package bytes are changed or republished.

### Added

- Toolkit: bounded cryptographic discovery, versioned policy evaluation, inventory, CBOM, assisted migration planning, local MCP and research tools.
- Independent Runtime: native provider-based cryptographic execution, without external npm dependencies.

### Security and limitations

- Experimental and unaudited; historical limitations L01–L07 apply.
- Subsequently identified Toolkit availability findings SA-2026-12-15-01 and CR-01 remain relevant to the published version; avoid untrusted projects without an external process deadline.
- Published archive hashes and maintainer-run installation evidence are recorded in the [public release documentation](doc/contributing.html#public-release). No maintainer signature or independent audit is asserted.
