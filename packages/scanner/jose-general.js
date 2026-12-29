import ts from 'typescript';
import { memberAccess } from './module-binding.js';
import { property, plainOptions, erasedExpression, unwrapKeyExpression } from './ast-values.js';
import { directBinding, singleUseBuilder } from './binding-flow.js';

// EN: `interpreted` bounds the links that may prove an algorithm; `walked` only locates the constructor.
// ES: `interpreted` limita los eslabones que pueden probar un algoritmo; `walked` solo localiza el constructor.
// PT: `interpreted` limita os elos que podem provar um algoritmo; `walked` só localiza o construtor.
const interpreted = 32;
const walked = 128;
const terminals = new Map([['sign', 'GeneralSign'], ['encrypt', 'GeneralEncrypt'], ['encode', 'UnsecuredJWT']]);
const claimSetters = new Set(['setIssuer', 'setSubject', 'setAudience', 'setIssuedAt',
  'setExpirationTime', 'setNotBefore', 'setJti']);

function constInitializer(context, node) {
  const symbol = context.checker.getSymbolAtLocation(node);
  const declaration = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  if (!declaration || !ts.isVariableDeclaration(declaration) || !ts.isVariableDeclarationList(declaration.parent) ||
      !(declaration.parent.flags & ts.NodeFlags.Const) || declaration.getStart() >= node.getStart()) return;
  return declaration.initializer;
}

// EN: Walks a fluent chain back to its constructor; `followed` is false once any link is only partly visible.
// ES: Recorre la cadena hasta su constructor; `followed` es falso si algún eslabón solo se ve en parte.
// PT: Percorre a cadeia até o construtor; `followed` é falso quando algum elo só é visível em parte.
function chain(context, start) {
  const steps = [];
  let receiver = start;
  let followed = true;
  for (let count = 0; count < walked; count++) {
    if (erasedExpression(receiver) || ts.isAwaitExpression(receiver)) receiver = receiver.expression;
    else if (ts.isIdentifier(receiver)) {
      const single = singleUseBuilder(context, receiver);
      if (!single) followed = false;
      receiver = single ?? constInitializer(context, receiver);
      if (!receiver) return;
    } else if (ts.isCallExpression(receiver)) {
      const member = memberAccess(receiver.expression);
      if (!member) return;
      if (receiver.questionDotToken || receiver.arguments.some(ts.isSpreadElement)) followed = false;
      steps.push({ name: member.name, args: receiver.arguments });
      receiver = member.receiver;
    } else if (ts.isNewExpression(receiver)) {
      if (receiver.arguments?.some(ts.isSpreadElement)) followed = false;
      if (steps.length > interpreted) followed = false;
      return { root: receiver, steps: steps.reverse(), followed };
    } else return;
  }
}

function headerRecord(context, argument) {
  const candidate = unwrapKeyExpression(argument);
  const record = candidate && unwrapKeyExpression(ts.isIdentifier(candidate)
    ? singleUseBuilder(context, candidate) : candidate);
  return plainOptions(record) ? record : null;
}

// EN: undefined means the header does not declare the name; null means it may, without a literal proof.
// ES: undefined significa que el encabezado no declara el nombre; null, que puede hacerlo sin prueba literal.
// PT: undefined significa que o cabeçalho não declara o nome; null, que pode declarar sem prova literal.
function declared(record, name) {
  if (record === undefined) return;
  if (record === null) return null;
  const value = property(record, name);
  if (value === undefined) return;
  return ts.isStringLiteral(value) ? value : null;
}

function signatureEntries(context, steps) {
  const signatures = [];
  let onSignature = false;
  for (const { name, args } of steps) {
    const current = signatures.at(-1);
    if (name === 'addSignature') {
      signatures.push({});
      onSignature = true;
    } else if (name === 'setProtectedHeader' && onSignature && args.length === 1 && current.header === undefined) {
      current.header = headerRecord(context, args[0]);
    } else if (name === 'done' && onSignature) onSignature = false;
    else if (!(name === 'setUnprotectedHeader' && onSignature)) return;
  }
  if (signatures.length) return signatures.map(item => declared(item.header, 'alg') ?? undefined);
}

function recipientAlgorithm(recipient, protectedHeader, sharedHeader) {
  const found = [protectedHeader, recipient, sharedHeader].map(record => declared(record, 'alg'));
  // EN: Header names must be disjoint, so one literal is proof unless another literal disagrees.
  // ES: Los nombres deben ser disjuntos: un literal prueba, salvo que otro literal discrepe.
  // PT: Os nomes devem ser disjuntos: um literal prova, salvo se outro literal discordar.
  const literals = found.filter(Boolean);
  if (literals.length && new Set(literals.map(item => item.text)).size === 1) return literals[0];
}

function encryptionEntries(context, steps) {
  let protectedHeader, sharedHeader;
  let onRecipient = false;
  const recipients = [];
  for (const { name, args } of steps) {
    const current = recipients.at(-1);
    if (name === 'addRecipient') {
      recipients.push({});
      onRecipient = true;
    } else if (name === 'setProtectedHeader' && !onRecipient && args.length === 1 && protectedHeader === undefined) {
      protectedHeader = headerRecord(context, args[0]);
    } else if (name === 'setSharedUnprotectedHeader' && !onRecipient && args.length === 1 && sharedHeader === undefined) {
      sharedHeader = headerRecord(context, args[0]);
    } else if (name === 'setUnprotectedHeader' && onRecipient && args.length === 1 && current.header === undefined) {
      current.header = headerRecord(context, args[0]);
    } else if (name === 'done' && onRecipient) onRecipient = false;
    else if (!(name === 'setKeyManagementParameters' && onRecipient ||
      name === 'setAdditionalAuthenticatedData' && !onRecipient)) return;
  }
  if (!recipients.length) return;
  return {
    keys: recipients.map(item => recipientAlgorithm(item.header, protectedHeader, sharedHeader)),
    content: declared(protectedHeader, 'enc') ?? undefined
  };
}

const keyEntry = argument => ({ jweKind: 'key', purpose: 'key-management', argument });
const contentEntry = argument => ({ jweKind: 'content', purpose: 'encryption', argument });

export function joseGeneralBinding(context, expression) {
  const terminal = memberAccess(expression);
  if (!terminal) return;
  if (terminal.name === 'decode') {
    const owner = directBinding(context, terminal.receiver);
    return owner?.library === 'jose' && owner.method === 'UnsecuredJWT'
      ? { library: 'jose', method: 'UnsecuredJWT.decode' } : undefined;
  }
  const expected = terminals.get(terminal.name);
  if (!expected || !ts.isCallExpression(expression.parent) || expression.parent.expression !== expression) return;
  const found = chain(context, terminal.receiver);
  if (!found) return;
  const constructor = directBinding(context, found.root.expression);
  if (constructor?.library !== 'jose' || constructor.method !== expected) return;
  const binding = { library: 'jose', method: expected + '.' + terminal.name, construct: found.root };
  if (expected === 'UnsecuredJWT') {
    return found.steps.every(step => claimSetters.has(step.name)) ? binding : undefined;
  }
  if (expected === 'GeneralSign') {
    const entries = found.followed ? signatureEntries(context, found.steps) : undefined;
    return { ...binding, entries: entries ?? [undefined] };
  }
  const entries = found.followed ? encryptionEntries(context, found.steps) : undefined;
  return { ...binding, entries: entries
    ? [...entries.keys.map(keyEntry), contentEntry(entries.content)]
    : [keyEntry(), contentEntry()] };
}
