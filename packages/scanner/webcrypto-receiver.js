import ts from 'typescript';
import { memberAccess, unbound } from './module-binding.js';
import { recordReferences } from './source-resolver.js';

export function directSubtle(checker, expression, allowOptional = false) {
  if (!expression) return false;
  const subtle = allowOptional && ts.isPropertyAccessExpression(expression) && expression.questionDotToken
    ? { receiver: expression.expression, name: expression.name.text } : memberAccess(expression);
  if (subtle?.name !== 'subtle') return false;
  if (unbound(checker, subtle.receiver, ['crypto'])) return true;
  const root = memberAccess(subtle.receiver);
  return root?.name === 'crypto' && unbound(checker, root.receiver, ['globalThis', 'window', 'self', 'global']);
}

export function closedWebCryptoParameterBinding(context, expression) {
  const { checker, parsed } = context;
  const access = memberAccess(expression);
  if (!access || !ts.isIdentifier(access.receiver) ||
      ['bind', 'call', 'apply', 'constructor', '__proto__', 'prototype'].includes(access.name)) return;
  if (!ts.isExternalModule(parsed) && !/\.(?:mjs|mts)$/i.test(context.file)) return;
  const receiver = access.receiver;
  const symbol = checker.getSymbolAtLocation(receiver);
  const declarations = symbol?.declarations;
  const parameter = declarations?.length === 1 ? declarations[0] : undefined;
  if (!parameter || !ts.isParameter(parameter) || parameter.name === receiver || !ts.isIdentifier(parameter.name)) return;
  const fn = parameter.parent;
  if (!ts.isFunctionDeclaration(fn) || fn.parent !== parsed || !fn.name || !fn.body ||
      fn.asteriskToken || fn.modifiers?.some(item => item.kind !== ts.SyntaxKind.AsyncKeyword) ||
      fn.parameters.length > 8 || fn.parameters.some(item =>
        !ts.isIdentifier(item.name) || item.initializer || item.dotDotDotToken)) return;
  const refs = recordReferences(context);
  const receiverRefs = refs?.get(symbol);
  if (receiverRefs?.length !== 2 || !receiverRefs.includes(parameter.name) ||
      !receiverRefs.includes(receiver)) return;

  // EN: Only a direct returned call and a single local invocation establish this bounded receiver.
  // ES: Solo una llamada devuelta directamente y una invocación local única establecen este receptor limitado.
  // PT: Apenas uma chamada retornada diretamente e uma invocação local única estabelecem este receptor limitado.
  const body = fn.body.statements;
  if (body.length !== 1 || !ts.isReturnStatement(body[0])) return;
  const returned = body[0].expression;
  const operation = returned && ts.isAwaitExpression(returned) ? returned.expression : returned;
  if (!operation || !ts.isCallExpression(operation) || operation.expression !== expression ||
      operation.questionDotToken || operation.arguments.some(ts.isSpreadElement)) return;
  const functionSymbol = checker.getSymbolAtLocation(fn.name);
  if (functionSymbol?.declarations?.length !== 1) return;
  const calls = refs?.get(functionSymbol);
  if (calls?.length !== 2 || !calls.includes(fn.name)) return;
  const reference = calls.find(item => item !== fn.name);
  const call = reference?.parent;
  if (!call || !ts.isCallExpression(call) || call.expression !== reference ||
      call.questionDotToken || call.arguments.length !== fn.parameters.length ||
      call.arguments.some(ts.isSpreadElement) || call.getStart() <= fn.getEnd()) return;
  const statement = ts.isAwaitExpression(call.parent) ? call.parent.parent : call.parent;
  if (!ts.isExpressionStatement(statement) || statement.parent !== parsed) return;
  const argument = call.arguments[fn.parameters.indexOf(parameter)];
  if (directSubtle(checker, argument)) return { library: 'webcrypto', method: access.name };
}
