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

## Editorial revision and translation protection

The second design replaces the original dark dashboard treatment with a light editorial composition, a source-to-report specimen, a technical demonstration band and ruled evidence sections. Each root layout declares its actual language, `translate="no"`, a `notranslate` class and Google no-translation metadata. Native translated editions are reached through EN/PT/ES links. This is a request to compliant translators, not a security boundary. Browser extensions can still modify the DOM; if the hydration overlay reports `_mst*` attributes or injected font elements, restore the original language and disable automatic browser translation for localhost, then reload. Do not hide the failure with suppressHydrationWarning. The browser regression runs in Chromium without translation extensions; it cannot establish Microsoft Edge's behavior on the maintainer's profile. It checks all locales, hydration/console errors, tab interactions, copying and horizontal overflow at desktop/mobile widths, with screenshots retained by CI.

## Integrated technical documentation

The canonical 13 semantic HTML guides remain in the repository's /doc directory. The website generator reads them before dev, test and build; it preserves original main content, existing anchors, tables, code and external references, adding only portal navigation, heading anchors, scroll containers and a local full-text section index. Generated public/docs files are ignored in Git. The documentation is available at /docs/index.html; links preserve the chosen reading locale. English is canonical. The existing local Translator API is used only on explicit language selection; on navigation, localized headings/navigation/summaries are available without initiating model downloads. Search is local, indexed from the canonical text plus existing multilingual summaries, not from machine-translated output. No database, accounts, API, upload or remote search. Rebuild or restart the dev server after source HTML changes (npm run docs:build also regenerates the files). Vercel must have access to the parent /doc directory when using website as its root; do not deploy a detached website-only checkout. The docs and landing page remain preview/noindex until release review.

Validation: tests compare every generated main body with its original, verify all page/fragment targets, source hashes and search cases. Browser CI checks the documentation entry link, language selection, local search, deep linking and responsive layout at 1440/360 px. The experimental online laboratory is outside this change; do not introduce arbitrary visitor code execution, secret handling or server-side scanning without a separate threat model and authorization.
