# Public output part correlation — 2026-12-17

[Graph scope run #1](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49973041436) passed at 89f35bb09296a4fd33b624860a73ba719aa90b07. The actual analyzer schema provides output.filename, output.coverage, part.filename, part.source_path and part.size. The 19 internal names yielded one explicit version (@edge-runtime/cookies 6.0.0); the other 18 remain unresolved. The exact manifest observations are preserved in portal-vendor-manifests.json. No inference from external React versions.

This follow-up matches complete recognized public chunk paths against the 61 verified asset inventory, after reproducing the full portal. It counts only positive-sized part references, preserves analyzer coverage labels, separates installed package identities from vendored and unresolved sources, and rejects missing output/part mappings. It does not claim that graph parts exhaustively represent all embedded software or that the analyzer graph independently hashes compiled module bodies. The report is research evidence, not the adopted portal SBOM. No changes to production, packages, protections or release authority.

CI #1833 completed: 17 successful jobs and one skipped package-preview; both Node versions passed. No change to the approved VEX. VM-05.03 remains blocked by unresolved SCA findings and enforcement. AI-assisted research.
