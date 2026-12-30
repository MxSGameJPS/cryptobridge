# Required SCA activation — maintainer handoff

**Current disposition:** the 2026-12-18 verified enforcement checkpoint at the end supersedes the historical activation prerequisite below. The independent review requirement remains for maturity claims and reductions in controls.

This narrow PR originated from main b80a3fa886b59b5fa1099aa42cafaa5a073c6807 and now incorporates main 1c70bf0d34d1ae30f9255208a2a99dc558886cf4, not the large research branch. The approved policy is https://github.com/MxSGameJPS/CryptoBridge/issues/21. The security corrective PR #18 has been integrated into main; revalidate the combined revision. The exact portal SBOM https://github.com/MxSGameJPS/CryptoBridge/blob/f34ee47b3db514afd8e0cac3abcc355ee70a9ac7/reviews/osps-public-0.1.0/portal.public.refined.draft.sbom.json is adopted by explicit authorization, with the original hash 50f35144f9031917f4da327a23716271705d8d28da15e452441c5519150a0586 and incomplete composition preserved.

1. A non-author human reviewer must review the workflow, scripts, tests, dependency scope, required check naming and permissions. Do not approve as the author or substitute AI review.
2. Check live push and pull-request runs. Known advisory findings or unverified responses must block, not be waived. No automatic merge or suppression. If current main is vulnerable, remediate the exact affected lockfiles in reviewed changes before merging a failing PR.
3. After review, an administrator must require the GitHub Actions check named **SCA policy enforcement** on main, preserve all existing required checks, require branches to be up to date and preserve the existing no-bypass and administrator enforcement rules, and establish non-author human review before claiming the Baseline 3 control. Review workflow/verifier changes through trusted non-author review. Do not remove other rules or temporarily bypass a failing check. Verify the combined candidate and bootstrap before requiring the check for every future change. A missing required check must block, not be waived.
4. Verify an actual PR is blocked by a failing check and that the required check is present for subsequent changes. Record settings and run URLs without credentials. Only then consider VM-05.03 Met; no compliance or certification claim merely from this PR.
5. Full license clearance and broader non-package supply chain scope remain separate limitations. Release requires exact-revision SCA success and explicit authorization. No Phase 2.

The connector previously received HTTP 403 reading branch protection, so the administrative step is not asserted complete. The base now includes the Semgrep workflow and Python lock from PR #18; the combined gate must validate the pinned Python dependencies and supplemental wcmatch advisory. No dependency was added by this PR. AI-assisted changes.

## Cross-PR scope reconciliation — 2026-12-17

PR #24's exact private fuzz manifest and lock from ada27ec5d7a5eacb2034815627ca4efb691a16e5 are staged byte-for-byte in this SCA candidate so all nine npm lockfiles and their matching manifests are required, not optional. Both OSV and npm audits evaluate the added fast-check 4.11.0 and pure-rand 8.4.2 identities. Only the dependency declarations are staged here; the execution harness and CI integration remain in PR #24. CI #1917 validated that harness on Node 22/24; this does not validate this SCA revision. The previous eight-lockfile npm audit was clear, but SCA #28 blocked on Semgrep Python dependencies, including the supplemental wcmatch advisory. No exemptions, dependency suppression, protection changes, or release authorization. Reconcile the identical manifest/lock paths on integration and separately review other build-only inputs. The earlier statement that no dependency was added describes the previous revision, not this one.

## SCA #32 and updated scanner experiment — 2026-12-17

CI #1921 passed 17/17, CodeQL #157, Semgrep #156 and Website #224 passed for 5fad488f1bc04151e3bd5fe29fa2ae139b1ba7a6. SCA #32 ([run](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/50154861963)) passed the policy tests and all nine npm audits, queried 236 identities and blocked seven previously known Python advisory records. Upstream Semgrep 1.190.0 still pins mcp 1.29.0 and restricts wcmatch to 8.x. Issues #11992 and #12098 and PR #12057 remain open; PR #12057 is not mergeable. No metadata override.

Opengrep 2.2.0 (released 2026-12-16, tag commit 9978e7fc9109cad51f34b7ee1aa6e856e5e9f348) publishes binary/certificate/signature digests, no SBOM asset. The isolated experimental workflow updates those pins, retains the upstream Cosign identity and runs as non-root without network in a separate namespace. The existing six rules are tested with 46 additional individually attributed synthetic JS/TS cases; any unexpected or missing rule ID blocks the experiment. No actual 2.2.0 results yet. The prior 2.1.0 successful experiment remains historical evidence at run 50124038614. No production scanner, required check, license declaration or SCA change; full dependency provenance and independent review still mandatory.

## Reconciliation with consolidated main — 2026-12-17

PR #26 integrated into main `41f5aa098bb1d0900cb4e252057d58cce1d5a2d2`; its tested synthetic merge tree matched the actual integrated tree. The candidate preserves the six newly integrated CI, CodeQL, property-test, archive-verification and regression-test paths, the four identical fuzz/schema manifest and lock blobs, and all three release integrity documentation sections. No advisory, package identity, policy gate, permissions or production scanner has been removed or weakened. The SCA gate must be rerun and its known seven Python tooling findings remain unresolved until verified remediation. Level 3 activation remains deferred; no publication or protection change is authorized. AI-assisted reconciliation.

## Build archive scope checkpoint — 2026-12-17

The proposed SCA check now inventories three direct build archive identities in its OSV queries: npm 12.2.3, @types/node 22.15.3 and undici-types 6.21.0. The verifier checks the reviewed archive paths, exact hash pins and download invocations; unexpected changes stop the evaluation. This bounded check is not a shell analyzer, does not enumerate npm's bundled dependencies and does not extend the nine-lockfile npm audit to these archives. License review and complete bundled dependency inventory remain pending. No advisory or existing gate is removed. Results require fresh CI.

Upstream latest release v1.190.0 (2026-12-17) still declares mcp 1.29.0 and wcmatch ~=8.3. The upstream MCP update PR #12057 remains open. The seven findings from SCA #38 remain unresolved; no incompatible override or scanner substitution. The branch must still reconcile with portal main f6c846dfdd1b18137ab39ec29acefd4c24bb4f43. AI-assisted changes.

## Portal release reconciliation — 2026-12-17

CI #1942 completed successfully (16 jobs passed; package-preview skipped). SCA #39 passed all 17 policy tests, queried 239 distinct identities including the three build archives, and reported all nine npm lock audits clear. Seven Python tooling advisory records remained; the gate correctly blocked. No new finding appeared for the three direct archive identities. These are observations for 6380d7b14fe1d37f5321a98693b65a3eecc9302f, not this reconciled candidate.

Reconcile only the existing draft with main f6c846dfdd1b18137ab39ec29acefd4c24bb4f43: 11 main-only paths copied with original Git blob identities; seven overlapping paths preserve the release text, new share card size and proposed supply-chain links and 18-URL sitemap expectation. Historical SBOM associations are not extended to new bytes. No merge into main, publication, scanner replacement or protection change. AI-assisted reconciliation.

## Reproducing the npm bootstrap inventory

From the repository root on Linux, use a local copy of the exact npm archive referenced by scripts/preview-npm12.sh. Run the generator only after reviewing the pin. It checks the archive before parsing. Never run the downloaded npm for inventory generation.

```sh
python3 scripts/inventory-npm-bundle.py /path/to/npm-12.2.3.tgz > /tmp/npm-bundle-review.json
cmp scripts/npm-bundle.json /tmp/npm-bundle-review.json
node --test test/dependency-intelligence.test.js test/dependency-audit.test.js
```

For a bootstrap update, review the archive origin, SHA-512, nested package paths, versions, manifest hashes, license evidence and advisory changes before updating the inventory, expected counts and SHA-256 of the JSON.stringify serialization. Review aliases and layout changes separately. The PR-controlled digest detects drift but cannot replace independent review. Preserve the supplemental wcmatch advisory. A change in reported coverage requires a fresh SCA run before considering activation.

## Post-merge status — 2026-12-18

Main `c07182e207933b0ac35c17e5be8fb6a53105b852`: [SCA #67](https://github.com/MxSGameJPS/cryptobridge/actions/runs/50407213422) passed, 389 queried identities (379 active), zero blocking findings, 35 historical input records preserved. All seven push workflows passed. [PR #22 maintainer exception](https://github.com/MxSGameJPS/cryptobridge/pull/22#issuecomment-7859050828) is not independent approval. Independent human review: awaiting the formal community launch and invitation. The public Research Preview packages and repository already exist; Saulo Pavanello has focused on conformity, validation and testing before initiating organized community review. Developers, localization contributors and application security (AppSec) specialists will be invited after that launch to review the work independently. This is not completed review, approval, certification or an audit. The maintainer's [explicit hardening exception](https://github.com/MxSGameJPS/cryptobridge/pull/29#issuecomment-7859406403) permits this fail-closed activation before independent review, not weakening protections. Main metadata confirms 17 required checks, including SCA (app 15368; enforcement everyone). The admin endpoint remained inaccessible, so strict/bypass settings are not independently verified. Independent review remains outstanding; do not claim OSPS-VM-05.03 or Baseline 3. No npm publication or Phase 2.


## Verified negative enforcement — 2026-12-18 (Brasília)

- [PR #30](https://github.com/MxSGameJPS/cryptobridge/pull/30#issuecomment-7859671410), head `2d151cff19c736840418d4950262ce40c2d0351a`: unauthorized empty lockfile, exit 2; all 16 other required checks passed, non-required REUSE failed for the unclassified file. 45 terminal check runs. SCA was the sole failed required context.
- [PR #31](https://github.com/MxSGameJPS/cryptobridge/pull/31#issuecomment-7859680547), head `81135c729a58dce0a7413531e88ec38f87fe9049`: known advisory in unused private research dev dependency; OSV 390/380 identities (four blocking advisories), npm audit blocked one lock and cleared eight; both exit 1. Other checks were pending at observation.
- Both PRs non-draft, blocked then closed unmerged; no merge attempted. Retain branches and evidence pending maintainer-approved cleanup. No policy/verifier change, publication or deployment. See [public documentation](../doc/openssf-supply-chain.html#required-sca-verification). No independent review or Baseline 3 claim.

## Historical tar advisories — 2026-12-29

SCA policy enforcement blocked a source-only pull request after four advisories were published for `tar` 7.5.22, the version bundled in the upstream npm 12.2.3 archive: GHSA-5vw7-xqq4-x9hg (medium), GHSA-2h56-6pjq-xv8m, GHSA-9pfw-68pj-348w and GHSA-hjrx-998g-jwmr (low). They are fixed in 8.1.4, 8.1.6, 8.1.3 and 8.1.1. The reconstructed npm already replaces that copy with `tar` 8.1.9, so no active version changes. The maintainer authorized adding the four identifiers to the reviewed historical list. They stay visible in the report. An active `tar` 7.5.22, any other new advisory and every malicious-package record still block. This is not independent review.

Later the same day six more advisories, all medium, were published for the same replaced `tar` 7.5.22: GHSA-5mp5-f8vr-fwgg (fixed in 8.0.4), GHSA-8282-h5g3-523j, GHSA-844h-fxvq-x544 and GHSA-p4w4-63wp-74wq (8.0.5), GHSA-fv35-hr65-fh5c (8.0.0) and GHSA-qm2x-gh7j-rqqf (8.0.3). The active `tar` 8.1.9 already contains every fix. The maintainer separately authorized adding these six identifiers under the same conditions.

## Active toolchain update — 2026-12-30

Two advisories published on 2026-12-30 (UTC) affected versions the reconstructed npm actually used: GHSA-q375-c72j-q2hj (low, `tar` before 8.2.1) and GHSA-p9q2-3w37-w9wr (medium, `minimatch` from 11.0.0 before 11.0.25). They were fixed by updating, not recorded as historical. The candidate now pins `tar` 8.2.3, `minimatch` 11.0.25 and its dependency `@isaacs/nonrecursive-glob-match` 1.1.14, as variant 12.2.3+cryptobridge.4. Archive SHA-512, registry signature and the BlueOak-1.0.0 license file were checked for each of the three. The maintainer authorized this update. That update did not change the historical list. The published Toolkit and Runtime packages do not contain these libraries. This is not independent review.

GHSA-q375-c72j-q2hj also covers the replaced `tar` 7.5.22 from the upstream npm archive. The maintainer separately authorized adding that identifier, for that version only, to the reviewed historical list. It stays visible in the report. The same identifier on an active version, any other new advisory and every malicious-package record still block.
