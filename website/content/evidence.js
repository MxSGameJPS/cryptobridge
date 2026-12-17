export const repo = 'https://github.com/MxSGameJPS/CryptoBridge';
export const release = Object.freeze({
  version: '0.1.0',
  date: '2026-12-14',
  source: 'e7aa739f7dd1750f42379c367d3de7252aa8dbbb',
  ci: repo + '/actions/runs/49324631850',
  consumer: repo + '/pull/5#issuecomment-7707679819',
  candidate: repo + '/pull/5#issuecomment-7706062827',
  authorization: repo + '/pull/5#issuecomment-7707026480',
  packages: [
    { id: 'toolkit', name: 'cryptobridge-research', compressed: '226.1 kB', unpacked: '886.9 kB', files: 129, dependencies: 1, sha256: '10dcc13c5333e20231c51746f19952c7ffd350fb8be26089a2785407ec0ce380', integrity: 'sha512-mglZAcfgJQuoDB/KxbbxzksHGvRmg7N9hSOQeBaBI0lKPyrt2d8oTJnH84nUotMSh+6RccYDvTlG6/ENDECC+Q==' },
    { id: 'runtime', name: 'cryptobridge-runtime-research', compressed: '17.7 kB', unpacked: '53.1 kB', files: 16, dependencies: 0, sha256: '7ac2740e7147ff411b0ec57b04e0d225ace2c8ce13cb6827a7842e08849db0ee', integrity: 'sha512-8UZbQW/G36ZT+AiLHm9HN1OM4cc+ZwrGsBugr2Cl7anouZSYJZuAEYuRuLQ+I425dJQMWH+9Rj19kbsfmLjmYQ==' }
  ]
});
export const fixture = "import { createHash } from 'node:crypto';\nexport const hash = createHash('sha256').update('test').digest('hex');\nexport const legacy = createHash('md5').update('test').digest('hex');\n";
export const signatureExample = "import { createBridge } from 'cryptobridge-runtime-research';\n\nconst bridge = createBridge({ allowedSuites: ['ed25519'] });\nconst { privateKey, publicKey } = bridge.generate('ed25519');\nconst message = Buffer.from('CryptoBridge');\nconst signature = bridge.sign('ed25519', privateKey, message);\nconsole.log(bridge.verify('ed25519', publicKey, message, signature));";
export const capture = {
  source: 'demo.mjs', scannerVersion: '0.1.0', policyVersion: '0.6.1',
  node: '22.16.0', scannerBuild: 'db94d1fb3ce7cdcc62536d94ea83fd5144f11eb88e19fa64580d3223d8df087e',
  operations: [
    { line: 2, algorithm: 'SHA-256', purpose: 'hash', confidence: 'static-call', status: 'verify-context' },
    { line: 3, algorithm: 'MD5', purpose: 'hash', confidence: 'static-call', status: 'review', risk: 'high' }
  ],
  cbom: { bomFormat: 'CycloneDX', specVersion: '1.6', components: ['MD5', 'SHA-256'], coverage: 'incomplete or unknown' },
  migration: { algorithm: 'MD5', action: 'Determine whether the hash is used for security or non-security checksums.', approvalRequired: true },
  inventoryWarning: 'No root package.json'
};

export const recognition = Object.freeze({ label: 'OpenSSF Baseline 2', url: 'https://www.bestpractices.dev/en/projects/18199', date: '2026-12-17' });
