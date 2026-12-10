import ts from 'typescript';
import { posix } from 'node:path';

export function commonjsTarget(file, specifier, sources, directories) {
  if (!/\.(?:js|cjs)$/.test(file) ||
      !/^(?:\.\/|(?:\.\.\/)+)(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+$/.test(specifier)) return;
  const base = posix.normalize(posix.join(posix.dirname(file), specifier));
  if (base === '..' || base.startsWith('../') || posix.isAbsolute(base)) return;
  const target = base + '.js';
  const names = directories?.get(posix.dirname(base));
  if (!names || !sources.has(target) || names.has(posix.basename(base).toLowerCase())) return;
  return target;
}

function exportedLiteral(context, name) {
  const { parsed } = context;
  if (parsed.statements.length !== 1) return;
  const statement = parsed.statements[0];
  if (!ts.isExpressionStatement(statement)) return;
  const assignment = statement.expression;
  if (!ts.isBinaryExpression(assignment) || assignment.operatorToken.kind !== ts.SyntaxKind.EqualsToken ||
      !ts.isPropertyAccessExpression(assignment.left) || assignment.left.questionDotToken ||
      !ts.isIdentifier(assignment.left.expression) || assignment.left.expression.text !== 'module' ||
      assignment.left.name.text !== 'exports' || !ts.isObjectLiteralExpression(assignment.right)) return;
  const fields = new Map();
  for (const property of assignment.right.properties) {
    if (!ts.isPropertyAssignment(property) ||
        !(ts.isIdentifier(property.name) || ts.isStringLiteral(property.name)) ||
        !ts.isStringLiteral(property.initializer) || property.initializer.text.length > 128 ||
        property.name.text === '__proto__' || fields.has(property.name.text)) return;
    fields.set(property.name.text, property.initializer.text);
  }
  return fields.get(name);
}

export function requiredLiteral(context, declaration, use) {
  const { parsed, checker, lookup, file } = context;
  if (!lookup?.commonjsTarget || ts.isExternalModule(parsed) ||
      !ts.isBindingElement(declaration) || declaration.initializer || declaration.dotDotDotToken ||
      !ts.isIdentifier(declaration.name) || !ts.isObjectBindingPattern(declaration.parent)) return;
  const variable = declaration.parent.parent;
  if (!ts.isVariableDeclaration(variable) || !ts.isVariableDeclarationList(variable.parent) ||
      !(variable.parent.flags & ts.NodeFlags.Const) || !ts.isVariableStatement(variable.parent.parent) ||
      variable.parent.parent.parent !== parsed || variable.parent.parent.end > use.getStart()) return;
  const call = variable.initializer;
  if (!call || !ts.isCallExpression(call) || call.questionDotToken || call.arguments.length !== 1 ||
      !ts.isIdentifier(call.expression) || call.expression.text !== 'require' ||
      checker.getSymbolAtLocation(call.expression)?.declarations?.length ||
      !ts.isStringLiteral(call.arguments[0])) return;
  const name = declaration.propertyName ?? declaration.name;
  if (!(ts.isIdentifier(name) || ts.isStringLiteral(name))) return;
  const target = lookup.commonjsTarget(file, call.arguments[0].text);
  const imported = target && lookup(target);
  if (!imported) return;
  const literal = exportedLiteral(imported, name.text);
  if (literal !== undefined) return { literal, target };
}
