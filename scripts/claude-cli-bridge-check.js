const blocked = 'exit 1; blocked=1; possibleBlocked=0';

export function compareCliBridge(rows, mode) {
  if (!['strict', 'investigative'].includes(mode) || !Array.isArray(rows)) {
    throw new TypeError('Invalid CLI/Bridge replay input');
  }
  const expected = new Map([
    ...['G-00', 'G-01', 'G-02', 'G-03', 'G-04', 'G-07', 'G-08', 'G-09'].map(id => [id, blocked]),
    ['G-05', 'exit ' + (mode === 'strict' ? 2 : 0) + '; blocked=0; possibleBlocked=0'],
    ['G-06', 'exit 2; blocked=0; possibleBlocked=1'],
    ['G-10', /^exit 3; stderr="CryptoBridge: arguments or operation failed\.[\s\S]*"$/],
    ['G-11', 'exit 2; stderr="CryptoBridge: source analysis failed (ENOENT)."'],
    ['G-12', 'exit 0; stderr=""'],
    ['G-13', 'exit 0'],
    ['B-01', 'original=true; malleated=true; distinctBytes=true'],
    ['B-02', 'false'],
    ['B-03', '{"truncated":false,"empty":false,"flipped":false,"nonCanonicalS":false}'],
    ['B-04', 'no-throw; equal=false; len=32'],
    ['B-05', /^throws:.+$/],
    ['B-06', 'rejected: Missing provider method: encapsulate'],
    ['B-07', /^[1-9]\d* bytes$/],
    ['B-08', 'rejected: Suite not authorized for this operation'],
    ['B-09', '{"0":true,"255":true,"256":"throws:RangeError"}']
  ]);
  const comparisons = [...expected].map(([id, want]) => {
    const matches = rows.filter(row => row?.id === id);
    const observed = matches.length === 1 ? matches[0].observed : null;
    const passed = typeof observed === 'string' &&
      (typeof want === 'string' ? observed === want : want.test(observed));
    return { id, expected: String(want), observed, occurrences: matches.length, passed };
  });
  const unexpectedIds = rows.filter(row => !expected.has(row?.id)).map(row => row?.id ?? null);
  return { mode, comparisons, unexpectedIds,
    passed: unexpectedIds.length === 0 && comparisons.every(row => row.passed) };
}
