export function coverageEvidence(report, { ignoreMissingRootManifest = false } = {}) {
  const unsupported = report.unsupportedFiles ?? [];
  const exclusions = report.scopeExclusions ?? [];
  const configurationScope = unsupported.some(item => item.kind === 'configuration');
  const unsupportedSource = unsupported.some(item => item.kind !== 'configuration');
  const excludedScope = exclusions.some(item => item.reason !== 'infrastructure');
  const unreviewedExclusion = exclusions.some(item => ['generated-directory', 'symbolic-link'].includes(item.reason) ||
    item.reason === 'infrastructure' && typeof item.path === 'string' && item.path.includes('/'));
  const inventoryWarning = report.inventory?.warnings?.some(warning =>
    !ignoreMissingRootManifest || warning !== 'No root package.json');
  const resolver = report.coverage?.resolver;
  const publicSpkiLimited = ['publicSpkiContextLimitHits', 'publicSpkiScanLimitHits'].some(name =>
    resolver && Object.hasOwn(resolver, name) && resolver[name] !== 0);
  const analysisIncomplete = Boolean(publicSpkiLimited || !report.coverage || report.coverage.truncated !== false ||
    report.skipped?.length || report.semanticSkipped?.length || report.lexicalSkipped?.length || report.inventory?.incomplete === true || inventoryWarning);
  return {
    analysisIncomplete,
    publicSpkiLimited,
    configurationScope,
    unsupportedSource,
    excludedScope,
    unreviewedExclusion,
    scopeLimited: configurationScope || unsupportedSource || excludedScope || unreviewedExclusion
  };
}
