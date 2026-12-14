# CryptoBridge — international launch website

Isolated Next.js application, not a library dependency and not part of either npm archive. English at /, Brazilian Portuguese at /pt-br/, Spanish at /es/. All three editions use authored static text; technical identifiers and real captured data stay canonical. Preview metadata is noindex until a production review.

Node.js 22 or later. From this directory, run:

```bash
npm install --ignore-scripts
npm test
npm run dev
```

Build: npm run build (static export to out/). The separate website CI installs and builds, checks all three HTML language attributes and retains the generated lockfile for review. Once reviewed, commit that lock and switch to npm ci. No root dependency or publication workflow is introduced. Vercel: create a separate website project with website as Root Directory, Next.js framework, static export, Node 22/24. Review a preview before production. Do not create paid resources or change deployment protection without approval.

The walkthrough uses a synthetic fixture run locally against the authorized Toolkit 0.1.0 tarball (SHA-256 in content/evidence.js), Node 22.16.0. It displays selected actual scan, CBOM and migration fields; it is not a browser scanner. Place the downloaded file inside an otherwise empty fixture directory and use the displayed commands. The published package's CI and consumer evidence have different scopes; L01–L07 remain. No user input execution, upload, analytics, credentials, server APIs or external font requests.

Public evidence: https://github.com/MxSGameJPS/CryptoBridge/pull/5#issuecomment-7707679819
