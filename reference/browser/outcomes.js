export function classifyFixedWidth(engine, version, rows) {
  const failures = [];
  const nativeLimitations = [];
  for (const row of rows) {
    const nativePassed = row.native.status === 'passed';
    const knownNativeFailure = engine === 'webkit' && version === '26.0' &&
      row.id === 'public-leading-zero' && row.native.status === 'failed' &&
      row.native.stage === 'import' && row.native.error === 'DataError';
    if (knownNativeFailure) nativeLimitations.push({ id: row.id, ...row.native });
    if ((!nativePassed && !knownNativeFailure) || row.bridge.status !== 'passed' ||
        row.alternateFormats?.raw?.status !== 'passed' || row.alternateFormats?.jwk?.status !== 'passed') {
      failures.push(row);
    }
  }
  return { failures, nativeLimitations };
}
