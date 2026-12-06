import ts from 'typescript';
import { posix } from 'node:path';

const modules = new Set(['crypto', 'node:crypto', 'jsonwebtoken']);
const algorithms = new Map([
  ['es256', 'P-256'], ['p-256', 'P-256'], ['prime256v1', 'P-256'], ['secp256r1', 'P-256'],
  ['rsa', 'RSA'], ['rsa-pss', 'RSA'], ['rs256', 'RSA'], ['rs384', 'RSA'], ['rs512', 'RSA'],
  ['ps256', 'RSA'], ['ps384', 'RSA'], ['ps512', 'RSA'],
  ['ed25519', 'Ed25519'], ['x25519', 'X25519'],
  ['aes-gcm', 'AES-GCM'], ['aes-cbc', 'AES-CBC'], ['hmac', 'HMAC'],
  ['rsassa-pkcs1-v1_5', 'RSA'], ['rsa-oaep', 'RSA'],
  ['md5', 'MD5'], ['sha1', 'SHA-1'], ['sha-1', 'SHA-1'],
  ['sha256', 'SHA-256'], ['sha-256', 'SHA-256'], ['sha384', 'SHA-384'], ['sha512', 'SHA-512'],
  ['ml-kem-512', 'ML-KEM'], ['ml-kem-768', 'ML-KEM'], ['ml-kem-1024', 'ML-KEM'],
  ['ml-dsa-44', 'ML-DSA'], ['ml-dsa-65', 'ML-DSA'], ['ml-dsa-87', 'ML-DSA']
]);

function moduleName(node) {
  const declaration = ts.findAncestor(node, ts.isImportDeclaration);
  const name = declaration?.moduleSpecifier;
  return name && ts.isStringLiteral(name) && modules.has(name.text) ? name.text : undefined;
}

function requireModule(checker, expression) {
  if (!expression || !ts.isCallExpression(expression) ||
      !ts.isIdentifier(expression.expression) || expression.expression.text !== 'require' ||
      checker.getSymbolAtLocation(expression.expression)?.declarations?.length ||
      expression.arguments.length !== 1) return;
  const name = expression.arguments[0];
  if (ts.isStringLiteral(name) && modules.has(name.text)) return name.text;
}

function commonBinding(checker, declaration) {
  if (ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent) &&
      (declaration.parent.flags & ts.NodeFlags.Const)) {
    const library = requireModule(checker, declaration.initializer);
    if (library) return { library };
  }
  if (ts.isBindingElement(declaration) && !declaration.initializer && !declaration.dotDotDotToken &&
      ts.isObjectBindingPattern(declaration.parent)) {
    const variable = declaration.parent.parent;
    if (!ts.isVariableDeclaration(variable) || !ts.isVariableDeclarationList(variable.parent) ||
        !(variable.parent.flags & ts.NodeFlags.Const)) return;
    const library = requireModule(checker, variable.initializer);
    const name = declaration.propertyName ?? declaration.name;
    if (library && (ts.isIdentifier(name) || ts.isStringLiteral(name))) return { library, method: name.text };
  }
}

function importBinding(checker, identifier) {
  const declaration = checker.getSymbolAtLocation(identifier)?.declarations?.[0];
  if (!declaration) return;
  const library = moduleName(declaration);
  if (!library) return commonBinding(checker, declaration);
  if (ts.isImportSpecifier(declaration) && !declaration.isTypeOnly && !declaration.parent.parent.isTypeOnly) {
    return { library, method: (declaration.propertyName ?? declaration.name).text };
  }
  if (ts.isNamespaceImport(declaration) || ts.isImportClause(declaration)) {
    if (ts.findAncestor(declaration, ts.isImportClause)?.isTypeOnly || declaration.isTypeOnly) return;
    return { library };
  }
}

function globalCrypto(checker, expression) {
  if (ts.isIdentifier(expression) && expression.text === 'crypto' &&
      !checker.getSymbolAtLocation(expression)?.declarations?.length) return true;
  return ts.isPropertyAccessExpression(expression) && expression.name.text === 'crypto' &&
    ts.isIdentifier(expression.expression) && expression.expression.text === 'globalThis' &&
    !checker.getSymbolAtLocation(expression.expression)?.declarations?.length;
}

function callee(checker, expression) {
  if (ts.isPropertyAccessExpression(expression) && ts.isPropertyAccessExpression(expression.expression) &&
      expression.expression.name.text === 'subtle' && globalCrypto(checker, expression.expression.expression)) {
    return { library: 'webcrypto', method: expression.name.text };
  }
  if (ts.isIdentifier(expression)) return importBinding(checker, expression);
  if (ts.isPropertyAccessExpression(expression) && ts.isIdentifier(expression.expression)) {
    const binding = importBinding(checker, expression.expression);
    if (binding && !binding.method) return { ...binding, method: expression.name.text };
  }
}

function exportedConstant(context, name) {
  const { parsed, checker } = context;
  const symbol = checker.getSymbolAtLocation(parsed);
  if (!symbol) return;
  const exported = checker.getExportsOfModule(symbol).find(item => item.name === name);
  const declarations = exported?.declarations;
  const declaration = declarations?.length === 1 ? declarations[0] : undefined;
  if (!declaration || !ts.isVariableDeclaration(declaration) ||
      !ts.isIdentifier(declaration.name) ||
      !ts.isVariableDeclarationList(declaration.parent) ||
      !(declaration.parent.flags & ts.NodeFlags.Const) ||
      !ts.isVariableStatement(declaration.parent.parent) ||
      declaration.parent.parent.parent !== parsed ||
      !declaration.parent.parent.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword)) return;
  return declaration.initializer;
}

function importedConstant(declaration, file, lookup) {
  if (!lookup || !ts.isImportSpecifier(declaration) || declaration.isTypeOnly ||
      declaration.parent.parent.isTypeOnly) return;
  const statement = ts.findAncestor(declaration, ts.isImportDeclaration);
  const specifier = statement?.moduleSpecifier;
  if (!specifier || !ts.isStringLiteral(specifier) ||
      !/^\.\.?\//.test(specifier.text) ||
      !/\.(?:js|jsx|mjs|cjs|ts|tsx)$/.test(specifier.text) ||
      /[\\?#]/.test(specifier.text)) return;
  const target = posix.normalize(posix.join(posix.dirname(file), specifier.text));
  if (target === '..' || target.startsWith('../') || posix.isAbsolute(target)) return;
  const context = lookup(target);
  if (!context) return;
  const initializer = exportedConstant(context, (declaration.propertyName ?? declaration.name).text);
  if (initializer) return { context, initializer, target };
}

function constant(context, node, state, depth = 0) {
  if (!node || depth > 16 || --state.remaining < 0) return;
  const { checker, file, lookup } = context;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text.length <= 128 ? node.text : undefined;
  }
  if (ts.isParenthesizedExpression(node)) return constant(context, node.expression, state, depth + 1);
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = constant(context, node.left, state, depth + 1);
    const right = constant(context, node.right, state, depth + 1);
    if (typeof left === 'string' && typeof right === 'string' && left.length + right.length <= 128) return left + right;
  }
  if (!ts.isIdentifier(node)) return;
  const symbol = ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node
    ? checker.getShorthandAssignmentValueSymbol(node.parent) : checker.getSymbolAtLocation(node);
  const declarations = symbol?.declarations;
  const declaration = declarations?.length === 1 ? declarations[0] : undefined;
  if (!declaration) return;
  if (ts.isVariableDeclaration(declaration) &&
      ts.isVariableDeclarationList(declaration.parent) &&
      (declaration.parent.flags & ts.NodeFlags.Const) &&
      declaration.getStart() < node.getStart()) {
    return constant(context, declaration.initializer, state, depth + 1);
  }
  const imported = importedConstant(declaration, file, lookup);
  if (imported) {
    state.sources.add(imported.target);
    return constant(imported.context, imported.initializer, state, depth + 1);
  }
}

function property(object, name) {
  if (!object || !ts.isObjectLiteralExpression(object)) return;
  if (object.properties.some(p => (!ts.isPropertyAssignment(p) && !ts.isShorthandPropertyAssignment(p)) || ts.isComputedPropertyName(p.name))) return;
  const matches = object.properties.filter(p => p.name.text === name);
  if (matches.length !== 1) return;
  return ts.isShorthandPropertyAssignment(matches[0]) ? matches[0].name : matches[0].initializer;
}

function argumentsFor(binding, args) {
  const { library, method } = binding;
  if (library === 'webcrypto') {
    const positions = { digest: ['hash', 0], generateKey: ['key-generation', 0],
      sign: ['signature', 0], verify: ['verification', 0], encrypt: ['encryption', 0],
      decrypt: ['decryption', 0], deriveBits: ['key-derivation', 0], deriveKey: ['key-derivation', 0],
      importKey: ['key-import', 2] };
    if (!Object.hasOwn(positions, method)) return;
    const [purpose, index] = positions[method];
    const argument = args[index];
    return { purpose, values: [argument && ts.isObjectLiteralExpression(argument)
      ? property(argument, 'name') : argument] };
  }
  if (library === 'jsonwebtoken') {
    if (method === 'sign') return { purpose: 'signature', values: [property(args[2], 'algorithm')] };
    if (method === 'verify') {
      const value = property(args[2], 'algorithms');
      return { purpose: 'verification', values: value && ts.isArrayLiteralExpression(value) ? [...value.elements] : [undefined] };
    }
    return;
  }
  const purpose = {
    createHash: 'hash', createHmac: 'mac', createECDH: 'key-agreement',
    generateKeyPair: 'key-generation', generateKeyPairSync: 'key-generation',
    createSign: 'signature-digest', createVerify: 'verification-digest'
  };
  if (!Object.hasOwn(purpose, method)) return;
  let value = args[0];
  if ((method === 'generateKeyPair' || method === 'generateKeyPairSync') &&
      value && ts.isStringLiteral(value) && value.text === 'ec') value = property(args[1], 'namedCurve');
  return { purpose: purpose[method], values: [value] };
}

function createContext(file, source, lookup) {
  const filename = 'input.' + (file.split('.').pop().toLowerCase());
  const parsed = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true);
  if (parsed.parseDiagnostics.length) return null;

  const options = { allowJs: true, noLib: true, noResolve: true, types: [], target: ts.ScriptTarget.Latest };
  const host = {
    getSourceFile: name => name === filename ? parsed : undefined,
    getDefaultLibFileName: () => '',
    writeFile() {},
    getCurrentDirectory: () => '',
    getDirectories: () => [],
    fileExists: name => name === filename,
    readFile: name => name === filename ? source : undefined,
    getCanonicalFileName: name => name,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n'
  };
  const program = ts.createProgram([filename], options, host);
  return { file, parsed, checker: program.getTypeChecker(), lookup };
}

export function createSourceResolver(sources) {
  const cache = new Map();
  function lookup(file) {
    if (!sources.has(file)) return;
    if (cache.has(file)) return cache.get(file);
    const context = createContext(file, sources.get(file), lookup);
    if (cache.size >= 16) cache.delete(cache.keys().next().value);
    cache.set(file, context);
    return context;
  }
  return lookup;
}

export function analyzeSource(file, source, lookup) {
  const context = lookup ? lookup(file) : createContext(file, source);
  if (!context) return { operations: [], status: 'parse-error' };
  const { parsed, checker } = context;
  const operations = [];
  const pending = [parsed];
  let visited = 0;
  while (pending.length) {
    const node = pending.pop();
    if (++visited > 100000) return { operations, status: 'node-limit' };
    if (ts.isCallExpression(node)) {
      const binding = callee(checker, node.expression);
      const operation = binding && argumentsFor(binding, node.arguments);
      if (operation) {
        const pos = parsed.getLineAndCharacterOfPosition(node.getStart(parsed));
        for (const value of operation.values.length ? operation.values : [undefined]) {
          const state = { remaining: 128, sources: new Set() };
          const raw = constant(context, value, state);
          operations.push({
            file, line: pos.line + 1, column: pos.character + 1,
            library: binding.library, method: binding.method, purpose: operation.purpose,
            algorithm: typeof raw === 'string' ? algorithms.get(raw.toLowerCase()) ?? null : null,
            confidence: 'static-call',
            ...(typeof raw === 'string' && state.sources.size ? { valueSources: [...state.sources].sort() } : {})
          });
        }
      }
    }
    const children = [];
    ts.forEachChild(node, child => { children.push(child); });
    pending.push(...children.reverse());
  }
  return { operations, status: 'parsed' };
}
