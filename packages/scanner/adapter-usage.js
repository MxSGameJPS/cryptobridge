import ts from 'typescript';
import { adapters } from './libraries/index.js';
import { memberAccess, unbound } from './module-binding.js';
import { unchangedVar, writeTarget } from './var-binding.js';
import { ambient } from './library-coverage.js';

const maxNodes = 100000;
const mention = /bcrypt|cookie-signature/;

function adapterName(specifier) {
  return specifier && ts.isStringLiteralLike(specifier) && adapters.has(specifier.text) ? specifier.text : undefined;
}

function loadedName(checker, node) {
  if (!ts.isCallExpression(node) || node.arguments.length !== 1 || node.questionDotToken) return;
  if (node.expression.kind !== ts.SyntaxKind.ImportKeyword && !unbound(checker, node.expression, ['require'])) return;
  return adapterName(node.arguments[0]);
}

function operationCall(node) {
  const parent = node.parent;
  if (ts.isCallExpression(parent) && parent.expression === node && !parent.questionDotToken) return parent;
}

const mutators = /^(?:Object\.(?:assign|defineProperty|defineProperties|setPrototypeOf)|Reflect\.(?:set|defineProperty|deleteProperty|setPrototypeOf))$/;

// EN: A computed member name of Object or Reflect counts as a mutator because it cannot be read.
// ES: Un nombre de miembro calculado de Object o Reflect cuenta como mutador porque no se puede leer.
// PT: Um nome de membro calculado de Object ou Reflect conta como mutador porque não pode ser lido.
function mutates(checker, callee) {
  while (ts.isParenthesizedExpression(callee)) callee = callee.expression;
  if (!ts.isPropertyAccessExpression(callee) && !ts.isElementAccessExpression(callee)) return false;
  let owner = callee.expression;
  if (ts.isPropertyAccessExpression(owner) && unbound(checker, owner.expression, ['globalThis', 'global'])) owner = owner.name;
  else if (!unbound(checker, owner, ['Object', 'Reflect'])) return false;
  if (!['Object', 'Reflect'].includes(owner.text)) return false;
  const name = ts.isPropertyAccessExpression(callee) ? callee.name : callee.argumentExpression;
  if (ts.isElementAccessExpression(callee) && !ts.isStringLiteralLike(name)) return true;
  return mutators.test(owner.text + '.' + name.text);
}

// EN: True when this expression, or a member of it, is assigned, deleted or handed to a built-in that changes it.
// ES: Cierto cuando esta expresión, o un miembro, se asigna, se borra o pasa a una función nativa que la cambia.
// PT: Verdadeiro quando esta expressão, ou um membro dela, é atribuído, apagado ou entregue a uma nativa que a altera.
function written(checker, node) {
  let use = ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node ? node.parent : node;
  if (writeTarget(use)) return true;
  while (memberAccess(use.parent)?.receiver === use || ts.isParenthesizedExpression(use.parent) ||
    ts.isAsExpression(use.parent) || ts.isNonNullExpression(use.parent)) use = use.parent;
  const call = use.parent;
  return ts.isCallExpression(call) && call.arguments[0] === use && mutates(checker, call.expression);
}

function boundNames(name) {
  if (ts.isIdentifier(name)) return [name];
  return name.elements.flatMap(element => ts.isBindingElement(element) ? boundNames(element.name) : []);
}

function exported(statement) {
  return Boolean(statement.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword));
}

// EN: A load is silent only when every use of what it binds is a listed call or auxiliary; anything else keeps the warning.
// ES: Una carga es silenciosa solo si cada uso de lo enlazado es una llamada listada o auxiliar; todo lo demás mantiene el aviso.
// PT: Uma carga só é silenciosa se todo uso do que ela liga é chamada listada ou auxiliar; qualquer outra coisa mantém o aviso.
export function adapterUsage(context, file, source) {
  const calls = new Map();
  const silent = new Set();
  const read = new Set();
  const usage = { calls, silent, read };
  const { parsed, checker } = context;
  if (!mention.test(source)) return usage;

  const references = new Map();
  const loads = [];
  const pending = [parsed];
  let visited = 0;
  let dynamic = false;
  while (pending.length) {
    const node = pending.pop();
    if (++visited > maxNodes) return usage;
    if (ts.isWithStatement(node) || ts.isIdentifier(node) && node.text === 'eval') dynamic = true;
    if (ts.isIdentifier(node)) {
      const parent = node.parent;
      const symbol = ts.isShorthandPropertyAssignment(parent) && parent.name === node
        ? checker.getShorthandAssignmentValueSymbol(parent)
        : ts.isExportSpecifier(parent) && (parent.propertyName ?? parent.name) === node
          ? checker.getExportSpecifierLocalTargetSymbol(parent)
          : checker.getSymbolAtLocation(node);
      if (symbol) {
        if (!references.has(symbol)) references.set(symbol, []);
        references.get(symbol).push(node);
      }
    } else if (ts.isImportDeclaration(node) && adapterName(node.moduleSpecifier) ||
        ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference) &&
        adapterName(node.moduleReference.expression) || loadedName(checker, node)) {
      if (!ambient(node, file)) loads.push(node);
    }
    ts.forEachChild(node, child => { pending.push(child); });
  }

  let complete = !dynamic;
  function record(library, method, call) {
    const adapter = adapters.get(library);
    if (Object.hasOwn(adapter.operations, method)) calls.set(call, { library, method, ...adapter.operations[method] });
    else if (!adapter.auxiliaries.includes(method)) return false;
    return true;
  }

  function memberUse(library, node) {
    const parent = node.parent;
    const member = parent && memberAccess(parent);
    if (!member || member.receiver !== node) return false;
    const call = operationCall(parent);
    return Boolean(call) && record(library, member.name, call);
  }

  function bound(library, name, declaration, kind, method) {
    const symbol = checker.getSymbolAtLocation(name);
    let uses = 0;
    for (const ref of references.get(symbol) ?? []) {
      if (ref === name || ts.findAncestor(ref, item => ts.isTypeReferenceNode(item) || ts.isTypeQueryNode(item))) continue;
      uses++;
      if (kind !== 'import' && ref.getStart() < declaration.getStart()) { complete = false; continue; }
      if (method === undefined) {
        if (!memberUse(library, ref)) complete = false;
      } else {
        const call = operationCall(ref);
        if (!call || !record(library, method, call)) complete = false;
      }
    }
    return uses;
  }

  function listed(library, method) {
    const adapter = adapters.get(library);
    return Object.hasOwn(adapter.operations, method) || adapter.auxiliaries.includes(method);
  }

  function importDeclaration(node) {
    const library = node.moduleSpecifier.text;
    const clause = node.importClause;
    if (!clause) { complete = false; return; }
    if (clause.isTypeOnly) return;
    const names = [];
    if (clause.name) names.push([clause.name]);
    const named = clause.namedBindings;
    if (named && ts.isNamespaceImport(named)) names.push([named.name]);
    else if (named) {
      for (const element of named.elements) {
        if (element.isTypeOnly) continue;
        const imported = (element.propertyName ?? element.name).text;
        if (imported === 'default') names.push([element.name]);
        else {
          if (!listed(library, imported)) complete = false;
          names.push([element.name, imported]);
        }
      }
    }
    if (exported(node)) complete = false;
    let uses = 0;
    for (const [name, method] of names) uses += bound(library, name, node, 'import', method);
    // EN: One unused specifier beside used ones changes nothing; a declaration with no use at all still warns.
    // ES: Un especificador sin uso junto a otros usados no cambia nada; una declaración sin ningún uso avisa.
    // PT: Um especificador sem uso ao lado de usados não muda nada; uma declaração sem uso algum avisa.
    if (!uses) complete = false;
  }

  function loadExpression(library, node) {
    let use = node;
    const dynamicImport = node.expression.kind === ts.SyntaxKind.ImportKeyword;
    while (ts.isParenthesizedExpression(use.parent)) use = use.parent;
    if (dynamicImport) {
      if (!ts.isAwaitExpression(use.parent)) return false;
      use = use.parent;
      while (ts.isParenthesizedExpression(use.parent)) use = use.parent;
    }
    const parent = use.parent;
    if (memberAccess(parent)?.receiver === use) return memberUse(library, use);
    if (!ts.isVariableDeclaration(parent) || parent.initializer !== use ||
        !ts.isVariableDeclarationList(parent.parent) || !ts.isVariableStatement(parent.parent.parent) ||
        exported(parent.parent.parent)) return false;
    const constant = Boolean(parent.parent.flags & ts.NodeFlags.Const);
    let uses = 0;
    if (ts.isIdentifier(parent.name)) {
      if (!constant && (dynamicImport || !unchangedVar(checker, parent))) return false;
      uses = bound(library, parent.name, parent, 'variable');
    } else {
      if (!constant || !ts.isObjectBindingPattern(parent.name) || !parent.name.elements.length) return false;
      for (const element of parent.name.elements) {
        const property = element.propertyName ?? element.name;
        if (element.initializer || element.dotDotDotToken || !ts.isIdentifier(element.name) ||
            !ts.isIdentifier(property) && !ts.isStringLiteral(property) || !listed(library, property.text)) return false;
        uses += bound(library, element.name, parent, 'variable', property.text);
      }
    }
    return uses > 0;
  }

  // EN: Every binding of a library shares one object, so one write invalidates all of them in the file.
  // ES: Todos los enlaces de una biblioteca comparten un objeto, así que una escritura invalida todos en el archivo.
  // PT: Todas as ligações de uma biblioteca compartilham um objeto, então uma escrita invalida todas no arquivo.
  function changes(node) {
    let names = [];
    let target;
    if (ts.isImportDeclaration(node)) {
      const clause = node.importClause;
      const named = clause?.namedBindings;
      names = [clause?.name, ...(!named ? [] : ts.isNamespaceImport(named) ? [named.name]
        : named.elements.map(element => element.name))].filter(Boolean);
    } else if (ts.isImportEqualsDeclaration(node)) names = [node.name];
    else {
      let use = node;
      while (ts.isParenthesizedExpression(use.parent) || ts.isAwaitExpression(use.parent)) use = use.parent;
      if (written(checker, use)) return true;
      const parent = use.parent;
      if (ts.isVariableDeclaration(parent) && parent.initializer === use) names = boundNames(parent.name);
      else if (ts.isBinaryExpression(parent) && parent.right === use &&
        parent.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(parent.left)) {
        names = [parent.left];
        target = parent.left;
      }
    }
    return names.some(name => (references.get(checker.getSymbolAtLocation(name)) ?? [])
      .some(ref => ref !== name && ref !== target && written(checker, ref)));
  }

  const changed = new Set();
  const loaded = new Map();
  for (const node of loads) {
    const library = ts.isImportDeclaration(node) ? node.moduleSpecifier.text
      : ts.isImportEqualsDeclaration(node) ? node.moduleReference.expression.text : loadedName(checker, node);
    if (changes(node)) changed.add(library);
    complete = !dynamic;
    if (ts.isImportDeclaration(node)) importDeclaration(node);
    else if (ts.isImportEqualsDeclaration(node)) {
      if (node.isTypeOnly) continue;
      if (exported(node)) complete = false;
      if (!bound(node.moduleReference.expression.text, node.name, node, 'import')) complete = false;
    } else if (!loadExpression(library, node)) complete = false;
    if (complete) loaded.set(node, library);
  }
  for (const [node, library] of loaded) {
    if (changed.has(library)) continue;
    silent.add(node);
    if (!(ts.isImportDeclaration(node) && node.importClause?.isTypeOnly)) read.add(library);
  }
  for (const [call, { library }] of calls) {
    if (changed.has(library)) calls.delete(call);
  }
  return usage;
}

// EN: Without version evidence nothing is confirmed; only the version check in scan() may upgrade this state.
// ES: Sin evidencia de versión nada se confirma; solo la comprobación de versión de scan() puede elevar este estado.
// PT: Sem evidência de versão nada é confirmado; só a conferência de versão do scan() pode elevar este estado.
export function adapterOperation(position, { library, method, purpose, algorithm }) {
  return {
    ...position, library, method, purpose,
    algorithm: null, possibleAlgorithms: [algorithm], possibleAlgorithmsIncomplete: true,
    libraryVersion: { status: 'unverified' }, confidence: 'static-call'
  };
}
