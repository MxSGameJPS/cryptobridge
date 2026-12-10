function site(item) {
  return typeof item.file === 'string' && item.file.length > 0 &&
    Number.isSafeInteger(item.line) && item.line > 0 &&
    typeof item.algorithm === 'string' && item.algorithm.length > 0
    ? JSON.stringify([item.file, item.line, item.algorithm]) : undefined;
}

function column(item) {
  return Number.isSafeInteger(item.column) && item.column > 0 ? item.column : undefined;
}

function lexicalSite(finding) {
  if (finding.context === 'comment' || finding.fileRole === 'declaration') return;
  return site(finding);
}

export function unmatchedLexicalFindings(findings, operations) {
  const sites = new Map();
  for (const operation of operations) {
    if (operation.confidence !== 'static-call') continue;
    const key = site(operation);
    const start = column(operation);
    if (key !== undefined && start !== undefined) {
      sites.set(key, Math.min(sites.get(key) ?? start, start));
    }
  }
  const counts = new Map();
  for (const finding of findings) {
    const key = lexicalSite(finding);
    if (key !== undefined && sites.has(key)) counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return findings.filter(finding => {
    const key = lexicalSite(finding);
    const start = column(finding);
    return key === undefined || counts.get(key) !== 1 || start === undefined || start < sites.get(key);
  });
}
