import ts from 'typescript';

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

function constant(checker, node, depth = 0) {
  if (!node || depth > 16) return;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (ts.isParenthesizedExpression(node)) return constant(checker, node.expression, depth + 1);
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = constant(checker, node.left, depth + 1);
    const right = constant(checker, node.right, depth + 1);
    if (typeof left === 'string' && typeof right === 'string' && left.length + right.length <= 128) return left + right;
  }
  if (ts.isIdentifier(node)) {
    const declarations = checker.getSymbolAtLocation(node)?.declarations;
    const declaration = declarations?.length === 1 ? declarations[0] : undefined;
    if (declaration && ts.isVariableDeclaration(declaration) &&
        ts.isVariableDeclarationList(declaration.parent) &&
        (declaration.parent.flags & ts.NodeFlags.Const) &&
        declaration.getStart() < node.getStart()) {
      return constant(checker, declaration.initializer, depth + 1);
    }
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

export function analyzeSource(file, source) {
  const filename = 'input.' + (file.split('.').pop().toLowerCase());
  const parsed = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true);
  if (parsed.parseDiagnostics.length) return { operations: [], status: 'parse-error' };

  // Resolve local bindings without reading dependencies, tsconfig or the target filesystem.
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
  const checker = program.getTypeChecker();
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
          const raw = constant(checker, value);
          operations.push({
            file, line: pos.line + 1, column: pos.character + 1,
            library: binding.library, method: binding.method, purpose: operation.purpose,
            algorithm: typeof raw === 'string' ? algorithms.get(raw.toLowerCase()) ?? null : null,
            confidence: 'static-call'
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
