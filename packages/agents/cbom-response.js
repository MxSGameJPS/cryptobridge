import { isDeepStrictEqual } from 'node:util';
import { toCbom } from '../reports/cbom.js';
import { policy } from '../policy/index.js';
import { unavailable } from './workspace.js';

const limit = 4096;
const prefix = 'cryptobridge:';
const purposes = new Set(['hash', 'mac', 'signature', 'verification', 'signature-digest',
  'verification-digest', 'key-agreement', 'key-generation', 'key-import', 'key-export', 'key-derivation',
  'password-hashing', 'password-verification', 'salt-generation',
  'encryption', 'decryption', 'key-management', 'key-wrap', 'key-unwrap', 'encapsulation',
  'decapsulation', 'private-key-operation', 'public-key-operation', 'unknown']);
const exact = (value, keys) => value !== null && typeof value === 'object' &&
  !Array.isArray(value) && Object.keys(value).length === keys.length &&
  keys.every(key => Object.hasOwn(value, key));
const integer = value => Number.isSafeInteger(value) && value >= 0 && value <= limit;
const decimal = value => typeof value === 'string' && /^(0|[1-9][0-9]{0,4})$/.test(value) &&
  Number(value) <= limit;
const knownFamily = value => typeof value === 'string' && Object.hasOwn(policy.statuses, value);
const metadata = toCbom({ schemaVersion: '1.1', operations: [] }).metadata;

function properties(items, allowed) {
  if (!Array.isArray(items) || items.length > allowed.length) throw new Error('Invalid properties');
  const result = new Map();
  for (const item of items) {
    if (!exact(item, ['name', 'value']) || typeof item.name !== 'string' ||
        !item.name.startsWith(prefix) || typeof item.value !== 'string') throw new Error('Invalid property');
    const key = item.name.slice(prefix.length);
    if (!allowed.includes(key) || result.has(key)) throw new Error('Unexpected property');
    result.set(key, item.value);
  }
  return result;
}

function countProperty(map, name, optional = false) {
  if (optional && !map.has(name)) return 0;
  const value = map.get(name);
  if (!decimal(value)) throw new Error('Invalid count');
  return Number(value);
}

function countMap(text, allowed, max) {
  const value = JSON.parse(text);
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid count map');
  const entries = Object.entries(value);
  if (!entries.length || !entries.every(([key, n]) => allowed(key) && integer(n) && n > 0 && n <= max) ||
      JSON.stringify(Object.fromEntries(entries.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0))) !== text) {
    throw new Error('Invalid count map');
  }
  return entries.reduce((sum, [, n]) => sum + n, 0);
}

function adaptedSource(name, props, curve) {
  const purpose = props.get('purpose');
  const hash = props.get('configured-hash');
  if (purpose === 'mac' && hash) return hash === 'SHA-1' ? ['notp', 'totp.gen'] : ['cookie-signature', 'sign'];
  if (purpose === 'password-hashing' && hash) return ['password-hash', 'generate'];
  if (!curve && hash && ['ECDSA', 'Ed25519'].includes(name) && ['signature', 'verification'].includes(purpose))
    return ['sshpk', purpose === 'signature' ? 'createSign' : 'createVerify'];
  if (curve && name === 'ECDSA') return purpose === 'key-generation'
    ? ['sshpk', 'generatePrivateKey'] : ['web-push', 'getVapidHeaders'];
  if (curve && name === 'ECDH') return curve === 'P-256' ? ['web-push', 'encrypt'] : ['nostr-tools', 'nip04.encrypt'];
  if (curve && name === 'Schnorr') return ['nostr-tools', purpose === 'verification' ? 'verifyEvent' : 'finalizeEvent'];
}

function componentCount(component) {
  if (!exact(component, ['type', 'bom-ref', 'name', 'cryptoProperties', 'properties']) ||
      !knownFamily(component.name) || component.name === 'none') throw new Error('Invalid component');
  const props = properties(component.properties, ['evidence-kind', 'identity-resolution',
    'occurrence-count', 'purpose', 'rsa-modulus-length-bits', 'dsa-modulus-length-bits', 'dsa-divisor-length-bits', 'rsa-padding', 'jwe-suite', 'jose-algorithm', 'configured-hash', 'rsa-scheme', 'allowlist-count']);
  const n = countProperty(props, 'occurrence-count');
  if (n === 0) throw new Error('Empty component');
  const nativeDsa = props.has('dsa-modulus-length-bits') || props.has('dsa-divisor-length-bits');
  const nativeRsa = props.has('rsa-padding');
  const sshpkGeneration = component.name === 'ECDSA' && props.get('purpose') === 'key-generation';
  const curve = (sshpkGeneration ? { secp256r1: 'nistp256', secp384r1: 'nistp384', secp521r1: 'nistp521' }
    : { secp256r1: 'P-256', secp256k1: 'secp256k1' })[component.cryptoProperties?.algorithmProperties?.curve];
  const adapted = adaptedSource(component.name, props, curve);
  const operation = {
    file: 'redacted', confidence: 'static-call', algorithm: component.name,
    purpose: props.get('purpose') ?? 'unknown',
    library: nativeDsa || nativeRsa ? 'node:crypto' : adapted?.[0] ?? (props.has('configured-hash') ? 'webcrypto' : 'jose'),
    method: adapted ? adapted[1] : nativeDsa ? 'generateKeyPairSync' : nativeRsa ? ({ encryption: 'publicEncrypt', decryption: 'privateDecrypt' })[props.get('purpose')] : props.has('configured-hash') ? ({
      'key-generation': 'generateKey', 'key-import': 'importKey', 'key-derivation': 'deriveBits',
      signature: 'sign', verification: 'verify'
    })[props.get('purpose')] : undefined,
    algorithmRole: props.has('allowlist-count') ? 'allowlist' : 'operation',
    ...(adapted?.[0] === 'sshpk' ? { libraryVersion: { status: 'verified', version: '1.18.0' } } : {}),
    parameters: {
      parameterSetIdentifier: component.cryptoProperties?.algorithmProperties?.parameterSetIdentifier,
      modulusLength: Number(props.get(nativeDsa ? 'dsa-modulus-length-bits' : 'rsa-modulus-length-bits')),
      divisorLength: Number(props.get('dsa-divisor-length-bits')),
      rsaPadding: props.get('rsa-padding'),
      jweSuite: props.get('jwe-suite'), joseAlgorithm: props.get('jose-algorithm'),
      configuredHash: props.get('configured-hash'), rsaScheme: props.get('rsa-scheme'), curve
    }
  };
  const expected = toCbom({ schemaVersion: '1.1', operations: [operation] }).components[0];
  for (const property of expected.properties) {
    if ([prefix + 'occurrence-count', prefix + 'allowlist-count'].includes(property.name)) property.value = String(n);
  }
  if (!isDeepStrictEqual(component, expected)) throw new Error('Noncanonical component');
  return n;
}

export function validateCbomResponse(value) {
  try {
    if (!exact(value, ['schemaVersion', 'status', 'format', 'cbom', 'reportAuthenticityVerified',
      'sourceRevalidated', 'approvalRequired', 'executionAuthorized']) ||
      value.schemaVersion !== '1.0' || value.status !== 'available' ||
      value.format !== 'cyclonedx-json' || value.reportAuthenticityVerified !== false ||
      value.sourceRevalidated !== false || value.approvalRequired !== true ||
      value.executionAuthorized !== false) return unavailable();
    const { cbom } = value;
    if (!exact(cbom, ['bomFormat', 'specVersion', 'version', 'metadata', 'components', 'properties']) ||
        cbom.bomFormat !== 'CycloneDX' || cbom.specVersion !== '1.6' || cbom.version !== 1 ||
        !isDeepStrictEqual(cbom.metadata, metadata) || !Array.isArray(cbom.components) ||
        cbom.components.length > limit) return unavailable();
    const refs = new Set();
    let known = 0;
    for (const component of cbom.components) {
      known += componentCount(component);
      if (refs.has(component['bom-ref']) || known > limit) return unavailable();
      refs.add(component['bom-ref']);
    }
    const props = properties(cbom.properties, ['scope', 'unresolved-operations', 'unresolved-by-purpose',
      'lexical-findings', 'unsigned-jose-evidence', 'possible-algorithm-counts',
      'partial-alternative-operations', 'candidate-group-disclosure', 'analysis-limit', 'coverage', 'static-call-sites']);
    if (props.get('scope') !== 'partial static discovery; not a complete cryptographic inventory' ||
        !['partial: excluded or unsupported sources', 'no reported read or parse errors',
          'incomplete or unknown'].includes(props.get('coverage')) ||
        (props.has('analysis-limit') && (props.get('analysis-limit') !== 'public-spki' ||
          props.get('coverage') !== 'incomplete or unknown'))) return unavailable();
    const unresolved = countProperty(props, 'unresolved-operations');
    const lexical = countProperty(props, 'lexical-findings');
    const unsigned = countProperty(props, 'unsigned-jose-evidence', true);
    const sites = countProperty(props, 'static-call-sites', true);
    if (props.has('static-call-sites') && (sites < 1 || sites > known + unresolved + unsigned)) return unavailable();
    if (known + unresolved + lexical + unsigned > limit ||
        (props.has('unsigned-jose-evidence') && unsigned === 0) ||
        props.has('unresolved-by-purpose') !== (unresolved > 0) ||
        (unresolved > 0 && countMap(props.get('unresolved-by-purpose'), key => purposes.has(key), unresolved) !== unresolved) ||
        props.has('possible-algorithm-counts') !== props.has('partial-alternative-operations') ||
        props.has('possible-algorithm-counts') !== props.has('candidate-group-disclosure')) return unavailable();
    if (props.has('possible-algorithm-counts')) {
      const occurrences = countMap(props.get('possible-algorithm-counts'), knownFamily, unresolved);
      if (props.get('candidate-group-disclosure') !== 'omitted: minimized export' ||
          countProperty(props, 'partial-alternative-operations') > Math.min(unresolved, occurrences)) return unavailable();
    }
    return value;
  } catch {
    return unavailable();
  }
}
