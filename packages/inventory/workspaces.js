export function safeLocation(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 1024 &&
    !/[\\:*?[\]{}\x00-\x1f]/.test(value) &&
    value.split('/').length <= 64 && value.split('/').every(part => part && part !== '.' && part !== '..');
}

export function workspacePatterns(value) {
  const patterns = [];
  let unsupported = false;
  if (value === undefined) return { patterns, unsupported };
  if (!Array.isArray(value) || value.length > 128) return { patterns, unsupported: true };
  for (const entry of value) {
    if (typeof entry !== 'string' || entry.startsWith('!')) { unsupported = true; continue; }
    const pattern = entry.replace(/^\.\//, '').replace(/\/$/, '');
    const base = pattern.endsWith('/*') ? pattern.slice(0, -2) : pattern;
    if (!safeLocation(base) || base.split('/').some(part => ['node_modules', '.git'].includes(part))) {
      unsupported = true;
      continue;
    }
    patterns.push({ base, wildcard: pattern.endsWith('/*') });
  }
  return { patterns, unsupported };
}

export function matchesWorkspace(location, patterns) {
  if (!safeLocation(location) || location.split('/').some(part => ['node_modules', '.git'].includes(part))) return false;
  return patterns.some(({ base, wildcard }) => wildcard
    ? location.startsWith(base + '/') && !location.slice(base.length + 1).includes('/')
    : location === base);
}
