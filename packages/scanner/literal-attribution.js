import ts from 'typescript';
import { rules } from './rules.js';
import { cryptoBinding } from './module-binding.js';
import { plainOptions, property, unwrapKeyExpression } from './ast-values.js';

const literalAttributionMethods = new Set(['createHash', 'hash', 'createHmac', 'createCipheriv', 'createDecipheriv']);

function webCryptoLiteralArgument(value) {
  const argument = unwrapKeyExpression(value?.argument);
  if (!argument) return;
  if (ts.isStringLiteral(argument) || ts.isNoSubstitutionTemplateLiteral(argument)) return argument;
  if (plainOptions(argument)) return unwrapKeyExpression(property(argument, 'name'));
}

export function directLiteralAttribution(context, binding, value, raw, algorithm, callLine) {
  if (cryptoBinding(binding) && literalAttributionMethods.has(binding.method)) {
    return literalAlgorithmLocation(context, value, raw, algorithm, callLine);
  }
  if (binding.library === 'jws') {
    const options = unwrapKeyExpression(value?.argument);
    const header = plainOptions(options) ? unwrapKeyExpression(property(options, 'header')) : undefined;
    const literal = value?.jwsHeader ? (plainOptions(header) ? property(header, 'alg') : undefined) : value;
    return literalAlgorithmLocation(context, literal, raw, algorithm, callLine);
  }
  if (binding.library !== 'webcrypto' || typeof raw !== 'string') return {};
  const name = raw.toUpperCase();
  const aes = /^(?:AES-CBC|AES-CTR|AES-GCM)$/.test(name);
  const rsaSignature = /^(?:RSA-PSS|RSASSA-PKCS1-V1_5)$/.test(name);
  const rsaEncryption = name === 'RSA-OAEP';
  const supported = binding.method === 'digest'
    ? /^(?:SHA-1|SHA-256|SHA-384|SHA-512)$/.test(name)
    : ['deriveBits', 'deriveKey'].includes(binding.method) ? /^(?:HKDF|PBKDF2)$/.test(name)
      : ['encrypt', 'decrypt'].includes(binding.method) ? aes || rsaEncryption
        : ['sign', 'verify'].includes(binding.method) ? rsaSignature
        : ['generateKey', 'importKey', 'wrapKey', 'unwrapKey'].includes(binding.method) &&
          (aes || name === 'AES-KW' || rsaEncryption ||
            (!value?.webWrapping && (name === 'HMAC' || rsaSignature)));
  if (!supported) return {};
  return literalAlgorithmLocation(context, webCryptoLiteralArgument(value), raw, algorithm, callLine);
}

export function literalAlgorithmLocation(context, value, raw, algorithm, callLine) {
  if (typeof raw !== 'string' || !value ||
      (!ts.isStringLiteral(value) && !ts.isNoSubstitutionTemplateLiteral(value))) return { algorithmColumn: null };
  const start = value.getStart(context.parsed) + 1;
  if (value.end - start + 1 > 1024) return { algorithmColumn: null };
  const position = context.parsed.getLineAndCharacterOfPosition(start);
  if (position.line < callLine) return { algorithmColumn: null };
  const source = context.parsed.text.slice(start, value.end - 1);
  if (/[\r\n\u2028\u2029]/.test(source)) return { algorithmColumn: null };
  const rule = rules.find(item => item.algorithm === algorithm);
  if (!rule) return { algorithmColumn: null };
  const exact = new RegExp('^(?:' + rule.pattern.source + ')$', rule.pattern.flags);
  const rsaPrefix = algorithm === 'RSA' && /^(?:RSA-PSS|RSA-OAEP)$/i.test(raw) &&
    source === raw && rule.pattern.exec(source)?.index === 0;
  if (!exact.test(raw) && !rsaPrefix) return { algorithmColumn: null };
  if (!(source === raw || (/\\(?:u|x)/.test(source) && !rule.pattern.test(source)))) {
    return { algorithmColumn: null };
  }
  return position.line === callLine
    ? { algorithmColumn: position.character + 1 }
    : { algorithmColumn: null, algorithmLocation: { line: position.line + 1, column: position.character + 1 } };
}
