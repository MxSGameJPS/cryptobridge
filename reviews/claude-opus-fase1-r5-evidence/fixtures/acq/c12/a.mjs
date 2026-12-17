export const h = new Function('c', 'a', 'd', 'return c.createHash(a).update(d).digest()');
