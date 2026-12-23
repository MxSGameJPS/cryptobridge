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
  version: '0.1.2',
  date: '2026-12-22',
  source: '68a4c84bf26015a6e54e4a7bcb6005c58936bd78',
  ci: repo + '/actions/runs/50946128649',
  consumer: repo + '/blob/main/reviews/community-readiness/toolkit-0.1.2.distribution-evidence.json',
  packages: [
    { id: 'toolkit', name: 'cryptobridge-research', version: '0.1.2', compressed: '274.1 kB', unpacked: '1.0 MB', files: 133, dependencies: 1, sha256: 'e039edcacd8af32b8a1343059e181fd802651065e516a7d3f7d1d9e8e81eb03e', integrity: 'sha512-Cs5caSAGAJMmKGMzy+W/sQai3KZ1q/tA3UuF5sUlusTOuPjWS3O32tEUYz4cXxpljiBQkJdm1NP/rAdKu9cjqw==' },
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
