// Round-5 replay of M4-01..07 (synthetic). node migration-r5.mjs <repo> <report.json from CLI scan>
import { createHash } from 'node:crypto'; import { readFileSync } from 'node:fs'; import { resolve } from 'node:path'; import { pathToFileURL } from 'node:url';
const u = f => pathToFileURL(resolve(process.argv[2], 'packages/migration', f)).href;
const { migrationWorklist } = await import(u('evidence.js')); const { prepareMigrationReview } = await import(u('snapshot.js')); const d = await import(u('decision.js'));
const report = JSON.parse(readFileSync(process.argv[3])); const sha = b => createHash('sha256').update(b).digest('hex');
const prepared = prepareMigrationReview(report); const worklist = prepared.worklist ?? migrationWorklist(report); const snap = prepared.snapshot ?? prepared;
console.log('review state', worklist.review?.state, 'provenance', snap.provenance);
const bytes = ['test-evidence', 'rollback-plan', 'compatibility-review', 'key-lifecycle-review'].map(kind => ({ kind, id: kind + '-1', bytes: new TextEncoder().encode(kind) }));
const art = bytes.map(({ kind, id, bytes: b }) => ({ kind, id, sha256: sha(b) })); const meta = { reviewerId: 'reviewer-a', reviewedAt: '2026-12-13T00:00:00.000Z' };
const decision = process.argv[4] ?? 'defer';
const rec = d.recordMigrationDecision(report, worklist, snap, { ...meta, decision, artifacts: art });
const S = JSON.stringify, as = r => S(d.assessMigrationDecision(report, worklist, snap, r));
console.log('M01', as(rec)); console.log('M02', S(d.verifyMigrationArtifacts(report, worklist, snap, rec, [...bytes].reverse())));
console.log('M03 tamper', S(d.verifyMigrationArtifacts(report, worklist, snap, rec, bytes.map((x, i) => i ? x : { ...x, bytes: new Uint8Array([1]) }))));
console.log('M03b missing', S(d.verifyMigrationArtifacts(report, worklist, snap, rec, bytes.slice(1))));
console.log('M04 zero hash', as(d.recordMigrationDecision(report, worklist, snap, { ...meta, decision, artifacts: art.map(a => ({ ...a, sha256: '0'.repeat(64) })) })));
const { recordSha256, ...p } = rec; p.reviewerId = 'forged'; console.log('M05 forged reviewer, digest recomputed', as({ ...p, recordSha256: sha('cryptobridge-migration-decision-v1\0' + S(p)) })); console.log('M05b forged, old digest', as({ ...p, recordSha256 }));
console.log('M06', as({ ...rec, artifactsVerified: true })); console.log('M07', as({ ...rec, executionAuthorized: true }));
