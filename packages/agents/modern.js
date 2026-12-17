const prefix = 'io.modelcontextprotocol/';
export const modernVersion = '2026-07-28';
const legacyVersions = ['2025-11-25', '2025-06-18'];
const versions = [modernVersion, ...legacyVersions];
const versionPattern = /^\d{4}-\d{2}-\d{2}$/;

function object(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function identity(value) {
  return object(value) && Object.hasOwn(value, 'name') && Object.hasOwn(value, 'version') &&
    [value.name, value.version].every(part => typeof part === 'string' &&
      part.length > 0 && part.length <= 128 && !/[\x00-\x1f\x7f]/.test(part));
}

export function hasModernEnvelope(params) {
  return object(params?._meta) && ['protocolVersion', 'clientCapabilities', 'clientInfo', 'logLevel']
    .some(key => Object.hasOwn(params._meta, prefix + key));
}

export function inspectModernParams(params) {
  if (!object(params) || !Object.hasOwn(params, '_meta') || !object(params._meta)) {
    return { status: 'invalid' };
  }
  const meta = params._meta;
  const version = meta[prefix + 'protocolVersion'];
  const capabilities = meta[prefix + 'clientCapabilities'];
  if (!Object.hasOwn(meta, prefix + 'protocolVersion') ||
      !Object.hasOwn(meta, prefix + 'clientCapabilities') ||
      typeof version !== 'string' || !versionPattern.test(version) ||
      !object(capabilities) ||
      Object.hasOwn(meta, prefix + 'clientInfo') && !identity(meta[prefix + 'clientInfo'])) {
    return { status: 'invalid' };
  }
  if (version !== modernVersion) {
    return { status: 'unsupported', requested: version };
  }
  return { status: 'valid' };
}

export function modernVersionError(id, requested) {
  if (typeof requested !== 'string' || !versionPattern.test(requested)) {
    throw new TypeError('Expected bounded protocol revision');
  }
  return { jsonrpc: '2.0', id, error: { code: -32022, message: 'Unsupported protocol version',
    data: { supported: [...versions], requested } } };
}

export function modernResult(id, result, version) {
  if (!object(result) || !identity({ name: 'cryptobridge-local', version })) {
    throw new TypeError('Invalid modern result');
  }
  return { jsonrpc: '2.0', id, result: { ...result, resultType: 'complete',
    _meta: { [prefix + 'serverInfo']: { name: 'cryptobridge-local', version } } } };
}

export function modernDiscovery(id, version) {
  return modernResult(id, { supportedVersions: [...versions],
    capabilities: { tools: { listChanged: false } }, ttlMs: 0, cacheScope: 'private' }, version);
}
