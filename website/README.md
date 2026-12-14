# CryptoBridge — international launch website

Isolated Next.js application, not a library dependency and not part of either npm archive. English at /, Brazilian Portuguese at /pt-br/, Spanish at /es/. All three editions use authored static text; technical identifiers and real captured data stay canonical. Preview metadata is noindex until a production review.

Node.js 22 or later. From this directory, run:

```bash
npm ci --ignore-scripts
npm test
npm run dev
```

Build: npm run build (static export to out/). The website uses the committed lockfile from the successful [Website #7](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49354319825) build of revision `1504346cdb7ceb35d62e20e0ee4d996a9532373d`. The artifact SHA-256 is `360f9f1549d7ce6ed1023cf8dbeea349ebc6a19661cc21f57cc8cc0397d540a5`; the lockfile SHA-256 is `4cd5841bca1868316d3b021702f436c418c3f3a04d01e6f1f56e5a8682120da9`. CI uses `npm ci`, checks for lockfile changes and gates on high or critical npm advisories. An audit is not security certification. No root dependency or publication workflow is introduced.

The walkthrough uses a synthetic fixture run locally against the authorized Toolkit 0.1.0 tarball (SHA-256 in content/evidence.js), Node 22.16.0. It displays selected actual scan, CBOM and migration fields; it is not a browser scanner. Place the downloaded file inside an otherwise empty fixture directory and use the displayed commands. The published package's CI and consumer evidence have different scopes; L01–L07 remain. No user input execution, upload, analytics, credentials, server APIs or external font requests.

Public evidence: https://github.com/MxSGameJPS/CryptoBridge/pull/5#issuecomment-7707679819

## Editorial revision and translation protection

The second design replaces the original dark dashboard treatment with a light editorial composition, a source-to-report specimen, a technical demonstration band and ruled evidence sections. Each root layout declares its actual language, `translate="no"`, a `notranslate` class and Google no-translation metadata. Native translated editions are reached through EN/PT/ES links. This is a request to compliant translators, not a security boundary. Browser extensions can still modify the DOM; if the hydration overlay reports `_mst*` attributes or injected font elements, restore the original language and disable automatic browser translation for localhost, then reload. Do not hide the failure with suppressHydrationWarning. The browser regression runs in Chromium without translation extensions; it cannot establish Microsoft Edge's behavior on the maintainer's profile. It checks all locales, hydration/console errors, tab interactions, copying and horizontal overflow at desktop/mobile widths, with screenshots retained by CI.

## Integrated technical documentation

The canonical 13 semantic HTML guides remain in the repository's /doc directory. The website generator reads them before dev, test and build; it preserves original main content, existing anchors, tables, code and external references, adding only portal navigation, heading anchors, scroll containers and a local full-text section index. Generated public/docs files are ignored in Git. The documentation is available at /docs/index.html; links preserve the chosen reading locale. English is canonical. The existing local Translator API is used only on explicit language selection; on navigation, localized headings/navigation/summaries are available without initiating model downloads. Search is local, indexed from the canonical text plus existing multilingual summaries, not from machine-translated output. No database, accounts, API, upload or remote search. Rebuild or restart the dev server after source HTML changes (npm run docs:build also regenerates the files). Vercel must have access to the parent /doc directory when using website as its root; do not deploy a detached website-only checkout. The docs and landing page remain preview/noindex until release review.

Validation: tests compare every generated main body with its original, verify all page/fragment targets, source hashes and search cases. Browser CI checks the documentation entry link, language selection, local search, deep linking and responsive layout at 1440/360 px. The signature Playground is a separate browser experiment; arbitrary visitor code execution, secret handling and server-side scanning remain out of scope.

## Static hosting and release gate

The website is an export of HTML, CSS and JavaScript, not a server application. Configure a separate Vercel project for this repository with Root Directory `website`, Node 24, and enable **Include source files outside of the Root Directory in the Build Step** so the generator can read `/doc`. The local `vercel.json` pins the install command, build command and output directory (`out`). No Lambda, Vercel Function, credentials or database are needed. Do not connect a deployment target that would publish unreviewed commits automatically to production.

After CI passes on the candidate revision, build a preview and check all three locale routes, the 13 documentation pages, search, deep links, mobile layout, developer console and deployment response headers. Verify that no server functions are deployed. Keep noindex until a separate production release decision. Do not create paid resources or change deployment protection without authorization. A future browser-only Playground must preserve these boundaries; any server component requires a separate threat model and approval.

Official hosting references: [Vercel monorepos FAQ](https://vercel.com/docs/monorepos/monorepo-faq), [Next.js static exports](https://nextjs.org/docs/app/guides/static-exports).

## Playground design checkpoint

The proposed threat model is maintained in the canonical [security guide](../doc/security.html#playground), not duplicated here. Website #9 and #10 succeeded; general CI #1661 and #1662 failed the roadmap length budget after the portal checkpoint was added. This candidate preserves that budget and the historical roadmap body and records the new design in the security guide. The correction passed CI #1663 and #1664 and Website #11 and #12. The initial signature Playground now runs the original adapter in a disposable module worker. Build generation verifies the source blob identity against the reviewed revision. Node and Chromium regression checks are included; hosted preview, cross-engine testing, CSP and cancellation/resource verification remain release gates. Production remains unapproved.

## Playground hardening candidate

The first signature implementation passed general CI [#1665](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49393679134) and [#1666](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49393690502) (16 successful jobs, private packaging skipped), and Website #13 and #14. The next candidate separates the lifecycle controller and shared protocol, validates bounded replies, discards stale callbacks, and terminates on completion, cancellation, timeout or page disposal. The 10-second watchdog is not a hard CPU or memory limit. Node tests use injected timers/workers; Chromium tests exercise real signature operations, observe requests and use a CI-only worker to probe the configured CSP. No probe is included in the exported site.

`vercel.json` adds response headers and a worker-specific CSP: `connect-src 'none'`, self-only scripts and no nested workers. The worker can load its own static modules. The browser CI mirrors these configured headers in its test server; `next dev` does not establish that Vercel applies them. Confirm actual response headers on the preview, test across browser engines and review document-level CSP separately before production. The portal stays noindex, including via X-Robots-Tag. No new dependency, server function or registry release is introduced.

## Cross-engine validation candidate

Website [#15](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49395557899) and [#16](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49395577106) passed the hardening checks. The cross-engine candidate runs the same exported portal in the isolated, locked Playwright Chromium, Firefox and WebKit references. All six locale/viewport combinations must complete both signature suites; each result is verified independently using Node crypto against the exported public key and fixture, with an altered-message negative check. The desktop English run checks the actual JSON download for both suites. Clipboard readback remains Chromium-only because permission support differs by engine. Each engine records its exact version, completed cases, CSP probe results and screenshots in its own evidence directory. Failures are not converted to passes. These are Linux browser references, not certification of Safari, Edge or all devices. The separate root WebKitGTK reference is unchanged. Hosting validation, document-wide CSP review and resource limitations remain outstanding. No additional website dependency or server function is introduced.

## Cross-engine failure diagnosis

Website #17 and #18 passed Chromium, including both native Node signature verification checks and JSON downloads, but Firefox and WebKit timed out waiting for the successful UI state. These failures are unresolved, not proof of an algorithm or CSP defect. The diagnostic candidate records the actual terminal state, bounded operation/error codes and a failure screenshot and JSON report. On failure, a local CI-only server compares the real protected worker, the same worker served without the worker-specific CSP, and the window reference for both suites. These paths use synthetic fixtures, are not present in the exported site, do not change Vercel headers, and cannot satisfy the release gate. The browser reference must still pass the original protected worker tests. No algorithm substitution or retry is introduced in the visitor workflow.

## Self-contained worker candidate

General CI #1671 and #1672 passed for the diagnostic revision. Website #19 and #20 failed Firefox and WebKit; the #19 differential showed both suites passed without worker-specific CSP and in the window reference, and WebKit explicitly rejected the imported module under worker-src. The build now generates the same public worker URL from the pinned canonical adapter, protocol, experiment and entry, with separate lexical scopes and explicit module-boundary transformations. No external bundler or new runtime dependency is introduced. The worker contains no import statements or dynamic imports; its syntax and 24 KiB uncompressed source budget are checked, and its build record contains adapter and worker SHA-256 digests. The original module sources are retained for the Node and CI differential references. Node tests execute the generated worker with a test message interface, check both suites and invalid input, and verify the recorded digests. The browser CI permits only the worker script request during the experiments. The CSP is unchanged; real Firefox, WebKit and Chromium approval is still required, as is hosted preview validation.
