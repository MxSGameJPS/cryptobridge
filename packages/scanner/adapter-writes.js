import ts from 'typescript';
import { unbound } from './module-binding.js';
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

const inside = (node, receiver) => node.expression === receiver &&
  (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node));

// EN: True when this expression, or a member of it, is assigned, deleted or handed to a built-in that changes it.
// ES: Cierto cuando esta expresión, o un miembro, se asigna, se borra o pasa a una función nativa que la cambia.
// PT: Verdadeiro quando esta expressão, ou um membro dela, é atribuído, apagado ou entregue a uma nativa que a altera.
export function written(checker, node) {
  let use = ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node ? node.parent : node;
  if (writeTarget(use)) return true;
  while (inside(use.parent, use) || ts.isParenthesizedExpression(use.parent) ||
    ts.isAsExpression(use.parent) || ts.isNonNullExpression(use.parent)) use = use.parent;
  const call = use.parent;
  return ts.isCallExpression(call) && call.arguments[0] === use && mutates(checker, call.expression);
}

export function boundNames(name) {
  if (ts.isIdentifier(name)) return [name];
  return name.elements.flatMap(element => ts.isBindingElement(element) ? boundNames(element.name) : []);
}

const passing = new Set([ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.AmpersandAmpersandToken]);

// EN: Follows the value through wrappers to every variable that receives it.
// ES: Sigue el valor por sus envoltorios hasta cada variable que lo recibe.
// PT: Segue o valor pelos invólucros até cada variável que o recebe.
export function aliasNames(use) {
  const names = [];
  for (let parent = use.parent; parent; use = parent, parent = use.parent) {
    if (ts.isVariableDeclaration(parent) && parent.initializer === use) names.push(...boundNames(parent.name));
    else if (ts.isBinaryExpression(parent)) {
      const kind = parent.operatorToken.kind;
      if (passing.has(kind) || kind === ts.SyntaxKind.CommaToken && parent.right === use) continue;
      if (kind !== ts.SyntaxKind.EqualsToken || parent.right !== use) break;
      if (ts.isIdentifier(parent.left)) names.push(parent.left);
      continue;
    } else if (inside(parent, use) || ts.isParenthesizedExpression(parent) || ts.isAwaitExpression(parent) ||
      ts.isAsExpression(parent) || ts.isSatisfiesExpression(parent) || ts.isTypeAssertionExpression(parent) ||
      ts.isNonNullExpression(parent) || ts.isConditionalExpression(parent) && parent.condition !== use) continue;
    break;
  }
  return names;
}
