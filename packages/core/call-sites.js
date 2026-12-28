export function countCallSites(operations) {
  return new Set(operations.map(item =>
    JSON.stringify([item.file, item.line, item.column, item.library, item.method]))).size;
}
