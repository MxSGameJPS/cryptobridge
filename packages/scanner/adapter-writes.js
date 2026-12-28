import ts from 'typescript';
import { memberAccess, unbound } from './module-binding.js';
import { writeTarget } from './var-binding.js';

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
export function written(checker, node) {
  let use = ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node ? node.parent : node;
  if (writeTarget(use)) return true;
  while (memberAccess(use.parent)?.receiver === use || ts.isParenthesizedExpression(use.parent) ||
    ts.isAsExpression(use.parent) || ts.isNonNullExpression(use.parent)) use = use.parent;
  const call = use.parent;
  return ts.isCallExpression(call) && call.arguments[0] === use && mutates(checker, call.expression);
}

export function boundNames(name) {
  if (ts.isIdentifier(name)) return [name];
  return name.elements.flatMap(element => ts.isBindingElement(element) ? boundNames(element.name) : []);
}

export function aliasNames(use) {
  while (memberAccess(use.parent)?.receiver === use || ts.isParenthesizedExpression(use.parent) ||
    ts.isAsExpression(use.parent) || ts.isNonNullExpression(use.parent)) use = use.parent;
  const parent = use.parent;
  if (ts.isVariableDeclaration(parent) && parent.initializer === use) return boundNames(parent.name);
  return ts.isBinaryExpression(parent) && parent.right === use && ts.isIdentifier(parent.left) &&
    parent.operatorToken.kind === ts.SyntaxKind.EqualsToken ? [parent.left] : [];
}
