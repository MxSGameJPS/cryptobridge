function site(item) {
  return typeof item.file === 'string' && item.file.length > 0 &&
    Number.isSafeInteger(item.line) && item.line > 0 &&
    typeof item.algorithm === 'string' && item.algorithm.length > 0
    ? JSON.stringify([item.file, item.line, item.algorithm]) : undefined;
}

export function unmatchedLexicalFindings(findings, operations) {
  const sites = new Set();
  for (const operation of operations) {
    if (operation.confidence !== 'static-call') continue;
    const key = site(operation);
    if (key !== undefined) sites.add(key);
  }
  return findings.filter(finding => {
    if (finding.context === 'comment' || finding.fileRole === 'declaration') return true;
    const key = site(finding);
    return key === undefined || !sites.has(key);
  });
}
