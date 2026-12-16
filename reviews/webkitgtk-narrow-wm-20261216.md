# Narrow WebKitGTK research — 2026-12-16

The consolidated candidate 990faff4b9a1592a8cba614e65ddcb6ac0ac1b6a passed CI #1799 (18/18), legacy Website #130, CodeQL #71 and Semgrep #70. Supplemental portal run 49913361442 passed the six 1440/480 CSS pixel scenarios, including signatures and added navigation/CSP checks. The 360 CSS pixel fullscreen launch returned 1024 × 768 in all three locales, before signature execution. This is an instrument failure, not demonstrated cryptographic failure.

This isolated experiment uses the same candidate and same pinned WebKitGTK packages, adds the Debian Openbox 3.6.1-12+b2 window manager to a separate reference image, explicitly invokes the WebDriver fullscreen command, records screen/outer/inner dimensions and still requires actual 360 CSS pixels. No zoom, simulated viewport, substituted engine or skipped assertion qualifies. The existing complementary gate remains unchanged. Sources: https://packages.debian.org/trixie/amd64/openbox and https://www.w3.org/TR/webdriver2/#fullscreen-window.

The alternative CycloneDX binary experiment 49913515351 verified the published file digest and executed the official CLI, but its version assertion rejected the upstream build metadata suffix before the interoperability assertions. The original OCI gate passed again in CI #1799; no replacement needed. The alternative experiment now checks the exact upstream-tag commit suffix instead of rejecting valid build metadata.

All results are scoped to their exact revision. Research results pending. No merge, release, signature or compliance approval.
