export function captureRegistrationEntries(source, allowEmpty, message) {
  if (!Array.isArray(source)) throw new TypeError(message);
  const count = source.length;
  if (!Number.isSafeInteger(count) || count < (allowEmpty ? 0 : 1) || count > 32) {
    throw new TypeError(message);
  }
  const entries = [];
  for (let index = 0; index < count; index++) {
    if (!Object.hasOwn(source, index)) throw new TypeError(message);
    const entry = source[index];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry) ||
        Object.keys(entry).length !== 2 || !Object.hasOwn(entry, 'id') || !Object.hasOwn(entry, 'path')) {
      throw new TypeError(message);
    }
    const { id, path } = entry;
    if (typeof id !== 'string' || typeof path !== 'string') throw new TypeError(message);
    entries.push({ id, path });
  }
  return entries;
}
