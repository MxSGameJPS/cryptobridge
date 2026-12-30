import ts from 'typescript';
import { entries } from './libraries/index.js';
import { memberAccess, unbound } from './module-binding.js';
import { erasedExpression } from './ast-values.js';
import { unchangedVar } from './var-binding.js';
import { aliasNames, boundNames, written } from './adapter-writes.js';
import { ambient } from './library-coverage.js';
import { instanceCalls, traceInstance } from './adapter-instances.js';
import { constant } from './constant-value.js';
import { evidenceState } from './key-evidence.js';

const maxNodes = 100000;
// EN: Bare words would match unrelated names.
// ES: Las palabras sueltas coinciden con otros nombres.
// PT: Palavras soltas casam com outros nomes.
const mention = /['"`](?:sshpk|openpgp|apache-md5|otpauth|unix-crypt-td-js|bcrypt|bcryptjs|cookie-signature|notp|password-hash|radius|web-push|nostr-tools(?:\/(?:pure|nip04|nip44|nip59))?)['"`]/;
// EN: Unconfirmed parameters stay off the report.
// ES: Parámetros sin confirmar no van al informe.
// PT: Parâmetros não confirmados não vão ao relatório.
export const adapterRecords = new WeakMap();

const grouped = (library, group) =>
  Object.keys(entries.get(library).operations).some(name => name.startsWith(group + '.'));
const isValue = (library, name) => Boolean(entries.get(library).values?.includes(name));

function valueRead(use) {
  while (ts.isParenthesizedExpression(use.parent) || ts.isAsExpression(use.parent) ||
    ts.isNonNullExpression(use.parent)) use = use.parent;
  const parent = use.parent;
  if (ts.isTaggedTemplateExpression(parent)) return parent.tag !== use;
  return !((ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === use);
}

function adapterName(specifier) {
  return specifier && ts.isStringLiteralLike(specifier) && entries.has(specifier.text) ? specifier.text : undefined;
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
  const auxiliary = new Map();
  const defaultNamespaces = new Set();
  const usage = { calls, silent, read, auxiliary, defaultNamespaces };
  const { parsed, checker } = context;
  if (!mention.test(source)) return usage;

  const references = new Map();
  const loads = [];
  const unresolved = new Set();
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
      } else unresolved.add(node.text);
    } else if (ts.isElementAccessExpression(node)) {
      if (ts.isStringLiteralLike(node.argumentExpression)) unresolved.add(node.argumentExpression.text);
      else {
        let receiver = node.expression;
        while (erasedExpression(receiver)) receiver = receiver.expression;
        if (receiver.kind === ts.SyntaxKind.ThisKeyword) unresolved.add('*');
      }
    } else if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) {
      const property = node.propertyName ?? node.name;
      if (ts.isIdentifier(property) || ts.isStringLiteral(property)) unresolved.add(property.text);
    } else if (ts.isImportDeclaration(node) && adapterName(node.moduleSpecifier) ||
        ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference) &&
        adapterName(node.moduleReference.expression) || loadedName(checker, node)) {
      if (!ambient(node, file)) loads.push(node);
    }
    ts.forEachChild(node, child => { pending.push(child); });
  }

  let complete = !dynamic;
  const traceBudget = { remaining: 20000 };
  const configured = new Set();
  const targets = new Map();
  const deferred = [];
  let currentLoad;
  const text = expression => {
    const value = constant(context, expression, evidenceState());
    return typeof value === 'string' ? value : undefined;
  };
  function record(entry, method, call, origin = call) {
    const adapter = entries.get(entry);
    if (!Object.hasOwn(adapter.operations, method)) return adapter.auxiliaries.includes(method);
    const parts = adapter.operations[method];
    calls.set(call, parts.map(({ evidence, ...base }) => ({ ...base, ...evidence?.(origin, text) })).map((spec, index) => ({
      ...spec, library: adapter.library, method: adapter.prefix + method, interval: adapter.interval + method,
      parameters: typeof spec.parameters === 'function' ? spec.parameters(call) : spec.parameters,
      ...(parts.length > 1 ? { part: { index: index + 1, total: parts.length } } : {})
    })));
    return true;
  }

  function readCall(library, method, call, defaultNamespace = false) {
    const adapter = entries.get(library);
    if (!adapter.inspect) return record(library, method, call) && instanceUnused(library, method, call);
    const result = adapter.inspect(method, call, (start, state, visit, consume) => {
      if (adapter.instanceOption) {
        deferred.push({ load: currentLoad, start, state, visit, consume: (_, use) => adapter.instanceOption(use, targets) });
        return true;
      }
      return traceInstance(context, start, references, traceBudget, state, visit, consume);
    }, configured.has(adapter.library));
    if (!result) return false;
    const interval = defaultNamespace && adapter.defaultNamespaceInterval;
    if (adapter.instanceOption && result.complete) targets.set(call, method);
    if (interval) defaultNamespaces.add(adapter.library);
    const byCall = new Map();
    for (const { node, category, ...spec } of result.records) {
      if (category) auxiliary.set(node, { library: adapter.library, method: spec.method, category });
      else {
        if (!byCall.has(node)) byCall.set(node, []);
        byCall.get(node).push({ ...spec, library: adapter.library, interval: interval || spec.method });
      }
    }
    for (const [node, parts] of byCall) calls.set(node, parts.map((part, index) => ({
      ...part, ...(parts.length > 1 ? { part: { index: index + 1, total: parts.length } } : {})
    })));
    return result.complete;
  }

  // EN: An instance that cannot be followed keeps the warning and reports none of its calls.
  // ES: Una instancia que no se puede seguir mantiene el aviso y no informa ninguna llamada.
  // PT: Instância que não dá para seguir mantém o aviso e não relata nenhuma chamada.
  function construct(library, group, node) {
    const adapter = entries.get(library);
    const kind = adapter.construct?.(group, node);
    if (!kind) return false;
    if (kind.register === 'operation') record(library, group, node);
    else if (kind.register) auxiliary.set(node, { library: adapter.library, method: group, category: adapter.random[group] });
    if (!kind.follow) return !kind.warn;
    const found = instanceCalls(context, node, references, unresolved);
    for (const use of found ?? []) record(library, group + '.' + use.name, use.node, node);
    return Boolean(found) && !kind.warn;
  }

  function memberUse(library, node, group, defaultNamespace = false) {
    const parent = node.parent;
    if (group && ts.isNewExpression(parent) && parent.expression === node) return construct(library, group, parent);
    const direct = !group && Object.hasOwn(entries.get(library).operations, 'default') && operationCall(node);
    if (direct) return record(library, 'default', direct);
    const member = parent && memberAccess(parent);
    if (!member || member.receiver !== node || member.name.includes('.')) return false;
    if (!group) {
      if (grouped(library, member.name)) return memberUse(library, parent, member.name, defaultNamespace);
      if (isValue(library, member.name)) return valueRead(parent);
    }
    const call = operationCall(parent);
    const method = group ? group + '.' + member.name : member.name;
    return Boolean(call) && readCall(library, method, call, defaultNamespace);
  }

  // EN: A parsed URI yields an unknown type and hash, so any generate or validate on it warns.
  // ES: Una URI analizada da un tipo y un hash desconocidos; todo generate o validate sobre ella avisa.
  // PT: Uma URI interpretada dá tipo e hash desconhecidos; todo generate ou validate nela avisa.
  function instanceUnused(library, method, call) {
    if (!entries.get(library).returnsInstance?.includes(method)) return true;
    return instanceCalls(context, call, references, unresolved)?.length === 0;
  }

  function bound(library, name, declaration, kind, method, defaultNamespace = false) {
    const symbol = checker.getSymbolAtLocation(name);
    let uses = 0;
    for (const ref of references.get(symbol) ?? []) {
      if (ref === name || ts.findAncestor(ref, item => ts.isTypeReferenceNode(item) || ts.isTypeQueryNode(item))) continue;
      uses++;
      if (kind !== 'import' && ref.getStart() < declaration.getStart()) { complete = false; continue; }
      if (method === undefined || grouped(library, method)) {
        if (!memberUse(library, ref, method, defaultNamespace)) complete = false;
      } else if (isValue(library, method)) {
        if (!valueRead(ref)) complete = false;
      } else {
        const call = operationCall(ref);
        if (!call || !(entries.get(library).inspect ? readCall(library, method, call, defaultNamespace) : record(library, method, call))) complete = false;
      }
    }
    return uses;
  }

  function listed(library, method) {
    const adapter = entries.get(library);
    return !method.includes('.') && (Object.hasOwn(adapter.operations, method) ||
      adapter.auxiliaries.includes(method) || grouped(library, method) || isValue(library, method));
  }

  function declared(node) {
    return ts.isVariableDeclarationList(node.parent) && ts.isVariableStatement(node.parent.parent) &&
      !exported(node.parent.parent);
  }

  function importDeclaration(node) {
    const library = node.moduleSpecifier.text;
    const clause = node.importClause;
    if (!clause) { complete = false; return; }
    if (clause.isTypeOnly) return;
    const names = [];
    if (clause.name) names.push([clause.name, undefined, true]);
    const named = clause.namedBindings;
    if (named && ts.isNamespaceImport(named)) names.push([named.name]);
    else if (named) {
      for (const element of named.elements) {
        if (element.isTypeOnly) continue;
        const imported = (element.propertyName ?? element.name).text;
        if (imported === 'default') names.push([element.name, undefined, true]);
        else {
          if (!listed(library, imported)) complete = false;
          if (!imported.includes('.')) names.push([element.name, imported]);
        }
      }
    }
    if (exported(node)) complete = false;
    let uses = 0;
    for (const [name, method, defaultNamespace] of names) uses += bound(library, name, node, 'import', method, defaultNamespace);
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
    if (operationCall(use) && Object.hasOwn(entries.get(library).operations, 'default')) return memberUse(library, use);
    const member = memberAccess(parent);
    if (member?.receiver === use) {
      const alias = parent.parent;
      if (!grouped(library, member.name) || !ts.isVariableDeclaration(alias) || alias.initializer !== parent) {
        return memberUse(library, use);
      }
      return declared(alias) && Boolean(alias.parent.flags & ts.NodeFlags.Const) && ts.isIdentifier(alias.name) &&
        bound(library, alias.name, alias, 'variable', member.name) > 0;
    }
    if (!ts.isVariableDeclaration(parent) || parent.initializer !== use || !declared(parent)) return false;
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
  function changes(node, library) {
    const adapter = entries.get(library);
    const configuration = adapter.configuration;
    function configAccess(use) {
      if (!configuration) return false;
      const member = memberAccess(use.parent);
      if (member?.receiver === use && member.name === configuration) {
        configured.add(adapter.library);
        return true;
      }
      return false;
    }
    let names = [];
    if (ts.isImportDeclaration(node)) {
      const clause = node.importClause;
      const named = clause?.namedBindings;
      names = [clause?.name, ...(!named ? [] : ts.isNamespaceImport(named) ? [named.name]
        : named.elements.map(element => element.name))].filter(Boolean);
    } else if (ts.isImportEqualsDeclaration(node)) names = [node.name];
    else {
      let use = node;
      while (ts.isParenthesizedExpression(use.parent) || ts.isAwaitExpression(use.parent)) use = use.parent;
      if (configAccess(use)) return false;
      if (written(checker, use)) return true;
      names = aliasNames(use);
    }
    // EN: A second variable reaches the same object, so its writes count too.
    // ES: Una segunda variable alcanza el mismo objeto; sus escrituras también cuentan.
    // PT: Uma segunda variável alcança o mesmo objeto; suas escritas também contam.
    const seen = new Set();
    while (names.length) {
      const name = names.pop();
      const symbol = checker.getSymbolAtLocation(name);
      if (seen.has(symbol)) continue;
      seen.add(symbol);
      const declaration = symbol?.declarations?.[0];
      if (configuration && declaration && (ts.isImportSpecifier(declaration) || ts.isBindingElement(declaration)) &&
          (declaration.propertyName ?? declaration.name).text === configuration) {
        configured.add(adapter.library);
        continue;
      }
      for (const ref of references.get(symbol) ?? []) {
        if (ref === name || configAccess(ref)) continue;
        if (written(checker, ref)) return true;
        names.push(...aliasNames(ref));
      }
    }
    return false;
  }

  const changed = new Set();
  const loaded = new Map();
  const loadLibrary = node => ts.isImportDeclaration(node) ? node.moduleSpecifier.text
    : ts.isImportEqualsDeclaration(node) ? node.moduleReference.expression.text : loadedName(checker, node);
  for (const node of loads) {
    const library = loadLibrary(node);
    const entry = entries.get(library);
    if (changes(node, library) || dynamic && entry.inspect) changed.add(entry.library);
  }
  for (const node of loads) {
    const library = loadLibrary(node);
    const { library: name } = entries.get(library);
    complete = !dynamic;
    currentLoad = node;
    if (ts.isImportDeclaration(node)) importDeclaration(node);
    else if (ts.isImportEqualsDeclaration(node)) {
      if (node.isTypeOnly) continue;
      if (exported(node)) complete = false;
      if (!bound(node.moduleReference.expression.text, node.name, node, 'import')) complete = false;
    } else if (!loadExpression(library, node)) complete = false;
    if (complete) loaded.set(node, name);
  }
  for (const { load, start, state, visit, consume } of deferred) {
    if (!traceInstance(context, start, references, traceBudget, state, visit, consume)) loaded.delete(load);
  }
  for (const [node, library] of loaded) {
    if (changed.has(library)) continue;
    silent.add(node);
    if (!(ts.isImportDeclaration(node) && node.importClause?.isTypeOnly)) read.add(library);
  }
  for (const [call, [{ library }]] of calls) {
    if (changed.has(library)) calls.delete(call);
  }
  for (const [node, { library }] of auxiliary) {
    if (changed.has(library)) auxiliary.delete(node);
  }
  return usage;
}

// EN: Without version evidence nothing is confirmed; only the version check in scan() may upgrade this state.
// ES: Sin evidencia de versión nada se confirma; solo la comprobación de versión de scan() puede elevar este estado.
// PT: Sem evidência de versão nada é confirmado; só a conferência de versão do scan() pode elevar este estado.
export function adapterOperation(position, record) {
  const { library, method, purpose, algorithm, part, conditional } = record;
  const operation = {
    ...position, library, method, purpose,
    algorithm: null, ...(algorithm === null ? {} : { possibleAlgorithms: [algorithm], possibleAlgorithmsIncomplete: true }),
    libraryVersion: { status: 'unverified' }, confidence: 'static-call',
    ...(part ? { part } : {}), ...(conditional ? { conditional } : {})
  };
  adapterRecords.set(operation, record);
  return operation;
}
