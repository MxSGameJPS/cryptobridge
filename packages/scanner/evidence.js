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
  const anchored = new Map();
  for (const operation of operations) {
    if (operation.confidence !== 'static-call') continue;
    const key = site(operation);
    if (key === undefined) continue;
    const start = column(operation);
    if (Object.hasOwn(operation, 'algorithmColumn') || Object.hasOwn(operation, 'algorithmLocation')) {
      const positions = anchored.get(key) ?? new Set();
      anchored.set(key, positions);
      if (start === undefined) continue;
      if (Object.hasOwn(operation, 'algorithmLocation')) {
        const location = operation.algorithmLocation;
        if (operation.algorithmColumn !== null || !location ||
            !Number.isSafeInteger(location.line) || location.line <= operation.line ||
            column(location) === undefined) continue;
        const target = site({ ...operation, line: location.line });
        const targetPositions = anchored.get(target) ?? new Set();
        targetPositions.add(location.column);
        anchored.set(target, targetPositions);
      } else {
        const anchor = operation.algorithmColumn;
        if (Number.isSafeInteger(anchor) && anchor > start) positions.add(anchor);
      }
    } else if (start !== undefined) {
      sites.set(key, Math.min(sites.get(key) ?? start, start));
    }
  }
  const counts = new Map();
  const exactCounts = new Map();
  for (const finding of findings) {
    const key = lexicalSite(finding);
    if (key === undefined) continue;
    if (sites.has(key)) counts.set(key, (counts.get(key) ?? 0) + 1);
    const start = column(finding);
    if (start !== undefined && anchored.get(key)?.has(start)) {
      const exact = JSON.stringify([key, start]);
      exactCounts.set(exact, (exactCounts.get(exact) ?? 0) + 1);
    }
  }
  return findings.filter(finding => {
    const key = lexicalSite(finding);
    const start = column(finding);
    if (key === undefined || start === undefined) return true;
    if (anchored.has(key)) {
      return finding.context !== 'string' || !anchored.get(key).has(start) ||
        exactCounts.get(JSON.stringify([key, start])) !== 1;
    }
    return counts.get(key) !== 1 || start < sites.get(key);
  });
}
