import ts from 'typescript';
import { cryptoBinding } from './module-binding.js';
import { algorithmEvidence } from './algorithm-evidence.js';
import { literalJwkType } from './key-evidence.js';
import { property, plainOptions, unwrapKeyExpression } from './ast-values.js';

// EN: A literal JWK is read only when no algorithm was proven; key values are never copied.
// ES: Un JWK literal solo se lee si no se probó ningún algoritmo; nunca se copian valores de clave.
// PT: Um JWK literal só é lido quando nenhum algoritmo foi provado; valores de chave nunca são copiados.
export function literalJwkEvidence(value, evidence) {
  if (!value || evidence.algorithm !== null || evidence.possibleAlgorithms?.length) return;
  const argument = value.webJwk ?? (value.joseJwk ? value.argument : undefined);
  const jwk = unwrapKeyExpression(argument);
  if (!plainOptions(jwk) || value.joseJwk && property(jwk, 'alg') !== undefined) return;
  const type = literalJwkType(jwk);
  if (type) return algorithmEvidence(type, { library: 'node:crypto', method: 'createPublicKey' });
}

export function secretKeyParameters(binding, args, algorithm) {
  if (algorithm !== 'AES' || !cryptoBinding(binding) || !['generateKey', 'generateKeySync'].includes(binding.method) ||
      args.some(ts.isSpreadElement) || !plainOptions(args[1])) return;
  const length = property(args[1], 'length');
  if (length && ts.isNumericLiteral(length) && ['128', '192', '256'].includes(length.text)) {
    return { parameterSetIdentifier: length.text };
  }
}
