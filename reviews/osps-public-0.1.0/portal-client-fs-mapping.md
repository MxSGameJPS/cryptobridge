# Client filesystem mapping and draft SBOM — 2026-12-17

[Run #2](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49973790122) verified all 61 public assets after the analyzer-enabled historical production build. Its correlation failed because all nine observed public chunk names were prefixed with the virtual namespace [client-fs]/_next/. The nine complete paths are recorded in the run log. The follow-up recognizes only that exact additional client namespace and retains rejection of server, traversal and unknown prefixes. No basename guessing.

The workflow now generates a research-only CycloneDX 1.6 draft after the existing correlation gate passes. It requires 61 exact file hashes, nine matched output records and unique paths, retains observed library identities and omits unknown versions, and explicitly declares an incomplete composition. No dependency edge or completeness is inferred. The schema-validation step uses the already pinned CycloneDX CLI. Results pending; this is neither adopted SBOM nor proof of comprehensive component attribution.

No changes to main, production, public npm artifacts, protection or VEX. QA-02.02 and VM-05.03 remain open. AI-assisted research.
