export function normalize(value) {
  return value.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
}

export function findSections(index, query, limit = 18) {
  const terms = normalize(query.trim()).split(/\s+/u).filter(Boolean).slice(0, 12);
  if (!terms.length) return [];
  const matches = [];
  for (const entry of index) {
    const title = normalize(entry.title);
    const heading = normalize(entry.heading);
    const text = normalize(entry.text);
    if (!terms.every(term => title.includes(term) || heading.includes(term) || text.includes(term))) continue;
    const score = terms.reduce((sum, term) => sum + (heading.includes(term) ? 6 : 0) + (title.includes(term) ? 3 : 0) + (text.includes(term) ? 1 : 0), 0);
    matches.push({ entry, score });
  }
  return matches.sort((a, b) => b.score - a.score).slice(0, limit).map(({ entry }) => entry);
}

export function snippet(text, query) {
  const term = normalize(query.trim()).split(/\s+/u)[0] || '';
  const position = normalize(text).indexOf(term);
  const start = Math.max(0, position - 65);
  return (start > 0 ? '…' : '') + text.slice(start, start + 185) + (text.length > start + 185 ? '…' : '');
}
