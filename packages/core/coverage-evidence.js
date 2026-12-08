export function coverageEvidence(report, { ignoreMissingRootManifest = false } = {}) {
  const unsupported = report.unsupportedFiles ?? [];
  const exclusions = report.scopeExclusions ?? [];
  const configurationScope = unsupported.some(item => item.kind === 'configuration');
  const unsupportedSource = unsupported.some(item => item.kind !== 'configuration');
  const excludedScope = exclusions.some(item => item.reason !== 'infrastructure');
  const unreviewedExclusion = exclusions.some(item => ['generated-directory', 'symbolic-link'].includes(item.reason));
  const inventoryWarning = report.inventory?.warnings?.some(warning =>
    !ignoreMissingRootManifest || warning !== 'No root package.json');
  const analysisIncomplete = Boolean(!report.coverage || report.coverage.truncated !== false ||
    report.skipped?.length || report.semanticSkipped?.length || report.lexicalSkipped?.length || inventoryWarning);
  return {
    analysisIncomplete,
    configurationScope,
    unsupportedSource,
    excludedScope,
    unreviewedExclusion,
    scopeLimited: configurationScope || unsupportedSource || excludedScope
  };
}
