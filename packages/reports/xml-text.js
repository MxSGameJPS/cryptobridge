export function isXmlText(value) {
  return typeof value === 'string' &&
    !/[^\u0009\u000A\u000D\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u.test(value);
}
