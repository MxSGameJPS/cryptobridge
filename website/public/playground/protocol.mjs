export const suites = Object.freeze(['ed25519', 'ecdsa-p256-sha256']);
export const revision = '7596eea4f2f83af42084a85f7930a5cb53f031b9';
export const fixtureText = 'CryptoBridge synthetic signature fixture';

function hasFields(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

export function validRequest(value) {
  return hasFields(value, ['experiment', 'suite']) && value.experiment === 'signature' && suites.includes(value.suite);
}

const resultFields = ['status', 'revision', 'suite', 'provider', 'fixture', 'original', 'tampered', 'wrongKey', 'nonExtractable', 'signature', 'publicSpki'];
const booleanFields = ['original', 'tampered', 'wrongKey', 'nonExtractable'];
const failureStatuses = ['invalid-request', 'unavailable', 'unknown'];

export function validateResult(value, suite) {
  if (hasFields(value, ['status']) && failureStatuses.includes(value.status)) return { status: value.status };
  if (!suites.includes(suite) || !hasFields(value, resultFields) ||
      value.suite !== suite || value.revision !== revision || value.provider !== 'web-crypto' ||
      value.fixture !== fixtureText || !booleanFields.every(field => typeof value[field] === 'boolean') ||
      typeof value.signature !== 'string' || !/^[a-f0-9]{128}$/.test(value.signature) ||
      typeof value.publicSpki !== 'string' || !/^(?:[a-f0-9]{2}){1,1024}$/.test(value.publicSpki)) {
    return { status: 'unknown' };
  }
  const expected = value.original && !value.tampered && !value.wrongKey && value.nonExtractable;
  if (value.status !== (expected ? 'passed' : 'failed')) return { status: 'unknown' };
  return Object.fromEntries(resultFields.map(field => [field, value[field]]));
}
