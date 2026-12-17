import { test } from 'node:test';
import assert from 'node:assert/strict';
import { escapeCoverage, verifyBoundedLexicalRecovery } from '../scripts/self-inventory-gate.js';

function fixture() {
  return {
    schemaVersion: '1.1', operations: [{}], findings: [], skipped: [], lexicalSkipped: [],
    scopeExclusions: [], unsupportedFiles: [], inventory: { warnings: [] },
    coverage: { truncated: false },
    semanticSkipped: [{ file: 'packages/bridge/webcrypto.js', reason: 'crypto-binding-escape' }]
  };
}

test('self-inventory CI gate requires explicit escape-only incompleteness', () => {
  const report = fixture();
  assert.deepEqual(escapeCoverage(report), ['packages/bridge/webcrypto.js']);
  assert.equal(report.semanticSkipped.length, 1);
  const acquisition = { file: 'other.js', reason: 'crypto-acquisition-unresolved' };
  assert.deepEqual(escapeCoverage({ ...report, semanticSkipped: [...report.semanticSkipped, acquisition] }),
    ['other.js', 'packages/bridge/webcrypto.js']);
  for (const change of [
    { semanticSkipped: [] },
    { semanticSkipped: [{ file: 'other.js', reason: 'crypto-binding-escape' }] },
    { semanticSkipped: [...report.semanticSkipped, { file: 'other.js', reason: 'analysis-error' }] },
    { semanticSkipped: [...report.semanticSkipped, ...report.semanticSkipped] },
    { coverage: { truncated: true } },
    { coverage: { truncated: false, resolver: { publicSpkiContextLimitHits: 1 } } },
    { skipped: ['other.js'] },
    { lexicalSkipped: [{ file: 'other.js', reason: 'finding-limit' }] },
    { inventory: { warnings: ['unexpected inventory failure'] } },
    { operations: [] }
  ]) assert.throws(() => escapeCoverage({ ...report, ...change }));
});

test('bounded lexical recovery preserves the global incomplete report and rejects unrelated loss',()=>{
  const original=fixture();
  const findings=Array.from({length:10000},(_,i)=>({file:'packages/a.js',line:i+1}));
  const coverage={truncated:true,timeLimitReached:false,entryLimitReached:false,enumerationLimitReached:false,filesRead:2,filesParsed:2,sourceBytes:20,configurationFiles:0,unsupportedSources:0};
  const report={...original,coverage,findings,operations:[{file:'packages/bridge/webcrypto.js'}],lexicalSkipped:[{file:'reviews/a.js',reason:'finding-limit'}]};
  const partCoverage={...coverage,truncated:false,filesRead:1,filesParsed:1,sourceBytes:10};
  const nonReview={...report,coverage:partCoverage,lexicalSkipped:[]};
  const review={...report,coverage:partCoverage,findings:[{file:'reviews/a.js',line:1}],operations:[],semanticSkipped:[],lexicalSkipped:[]};
  const parts=[nonReview,review];
  assert.equal(verifyBoundedLexicalRecovery(report,parts).additionalLexicalOccurrences,1);
  assert.deepEqual(escapeCoverage(report,parts),['packages/bridge/webcrypto.js']);
  assert.equal(report.coverage.truncated,true);
  assert.equal(report.lexicalSkipped.length,1);
  assert.throws(()=>escapeCoverage(report));
  for(const change of [{coverage:{...coverage,timeLimitReached:true}},{skipped:['unknown.js']},{lexicalSkipped:[{reason:'time-limit'}]},{inventory:{warnings:['failure']}},{operations:[]}])assert.throws(()=>escapeCoverage({...report,...change},parts));
  assert.throws(()=>escapeCoverage(report,[{...nonReview,operations:[{file:'packages/changed.js'}]},review]));
  assert.throws(()=>escapeCoverage(report,[nonReview,{...review,coverage:{...partCoverage,truncated:true}}]));
});
