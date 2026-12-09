const names = { chromium: 'chromium-headless-shell', firefox: 'firefox', webkit: 'webkit' };

export function browserReferenceIdentity(engine, manifest, browsers) {
  if (!Object.hasOwn(names, engine) || manifest?.name !== 'playwright-core' ||
      typeof manifest.version !== 'string' || !/^\d+\.\d+\.\d+$/.test(manifest.version)) {
    throw new TypeError('Invalid browser reference package');
  }
  if (!Array.isArray(browsers?.browsers)) throw new TypeError('Missing browser reference metadata');
  const rows = browsers.browsers.filter(row => row?.name === names[engine]);
  if (rows.length !== 1) throw new TypeError('Ambiguous browser reference metadata');
  const row = rows[0];
  if (typeof row.revision !== 'string' || !/^\d{1,8}$/.test(row.revision) ||
      typeof row.browserVersion !== 'string' || !/^\d+(?:\.\d+){1,4}$/.test(row.browserVersion)) {
    throw new TypeError('Invalid browser reference revision');
  }
  return { playwrightVersion: manifest.version, browserName: row.name,
    declaredRevision: row.revision, declaredBrowserVersion: row.browserVersion };
}
