export const repo = 'https://github.com/MxSGameJPS/CryptoBridge';
export const historicalRelease011 = Object.freeze({
  version: '0.1.1',
  date: '2026-12-17',
  source: '258103cc443347418032d90368f8cc968e0f336f',
  ci: repo + '/actions/runs/50180707012',
  consumer: repo + '/pull/27#issuecomment-7824813434',
  candidate: repo + '/pull/27#issuecomment-7824506302',
  authorization: repo + '/pull/27#issuecomment-7824525117',
  packages: [
    { id: 'toolkit', name: 'cryptobridge-research', version: '0.1.1', compressed: '252.2 kB', unpacked: '951.9 kB', files: 132, dependencies: 1, sha256: '8852a79789e479356c0f105926d03bd2129bc3138060788eafd42179ba0b20cb', integrity: 'sha512-3vMMFuiVD49Dl61ih6E9TIl1RAs1LMr/QnrYgX30vFd4fgqJBhRH+6AhyoMZ/3NNV6oy0Cr2dLL2G+UWL5oRsw==' },
    { id: 'runtime', name: 'cryptobridge-runtime-research', version: '0.1.0', compressed: '17.7 kB', unpacked: '53.1 kB', files: 16, dependencies: 0, sha256: '7ac2740e7147ff411b0ec57b04e0d225ace2c8ce13cb6827a7842e08849db0ee', integrity: 'sha512-8UZbQW/G36ZT+AiLHm9HN1OM4cc+ZwrGsBugr2Cl7anouZSYJZuAEYuRuLQ+I425dJQMWH+9Rj19kbsfmLjmYQ==' }
  ]
});
export const release = Object.freeze({
  version: '0.1.5',
  date: '2026-12-29',
  source: 'a544deba35af08d861b2c72cb6836482e399c789',
  ci: repo + '/actions/runs/52411016605',
  consumer: repo + '/blob/main/reviews/community-readiness/toolkit-0.1.5.distribution-evidence.json',
  packages: [
    { id: 'toolkit', name: 'cryptobridge-research', version: '0.1.5', compressed: '294.2 kB', unpacked: '1.1 MB', files: 150, dependencies: 1, sha256: '1d5ac9fa896ce3d4b1b20af1c445141317da604d79075330a238e359046d1884', integrity: 'sha512-yQFwP5ERM3HtPv6NEVf096bTRRQ/yxQElsbhZ1G+DwnTOs5mjRWCkyqdjcDjzMy78XEBiNyTuzfhXyLLXxcGjA==' },
    historicalRelease011.packages[1]
  ]
});
export const fixture = "import { createHash } from 'node:crypto';\nexport const hash = createHash('sha256').update('test').digest('hex');\nexport const legacy = createHash('md5').update('test').digest('hex');\n";
export const signatureExample = "import { createBridge } from 'cryptobridge-runtime-research';\n\nconst bridge = createBridge({ allowedSuites: ['ed25519'] });\nconst { privateKey, publicKey } = bridge.generate('ed25519');\nconst message = Buffer.from('CryptoBridge');\nconst signature = bridge.sign('ed25519', privateKey, message);\nconsole.log(bridge.verify('ed25519', publicKey, message, signature));";
export const capture = {
  source: 'demo.mjs', scannerVersion: '0.1.0', archiveSha256: '10dcc13c5333e20231c51746f19952c7ffd350fb8be26089a2785407ec0ce380', policyVersion: '0.6.1',
  node: '22.16.0', scannerBuild: 'db94d1fb3ce7cdcc62536d94ea83fd5144f11eb88e19fa64580d3223d8df087e',
  operations: [
    { line: 2, algorithm: 'SHA-256', purpose: 'hash', confidence: 'static-call', status: 'verify-context' },
    { line: 3, algorithm: 'MD5', purpose: 'hash', confidence: 'static-call', status: 'review', risk: 'high' }
  ],
  cbom: { bomFormat: 'CycloneDX', specVersion: '1.6', components: ['MD5', 'SHA-256'], coverage: 'incomplete or unknown' },
  migration: { algorithm: 'MD5', action: 'Determine whether the hash is used for security or non-security checksums.', approvalRequired: true },
  inventoryWarning: 'No root package.json'
};

export const recognition = Object.freeze({ label: 'OpenSSF Baseline 3', url: 'https://www.bestpractices.dev/en/projects/18199/baseline-3', passingLabel: 'OpenSSF Passing', passingUrl: 'https://www.bestpractices.dev/en/projects/18199/passing', silverUrl: 'https://www.bestpractices.dev/en/projects/18199/silver', verified: '2026-12-19' });
