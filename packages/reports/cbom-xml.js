import { toCbom } from './cbom.js';

function escapeXml(value) {
  if (typeof value !== 'string' || /[^\u0009\u000A\u000D\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u.test(value)) {
    throw new Error('Invalid XML 1.0 text');
  }
  return value.replace(/[&<>"'\t\r\n]/g, character => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;',
    '\t': '&#9;', '\r': '&#13;', '\n': '&#10;'
  })[character]);
}

function properties(items, indent) {
  return [
    indent + '<properties>',
    ...items.map(item => indent + '  <property name="' + escapeXml(item.name) + '">' + escapeXml(item.value) + '</property>'),
    indent + '</properties>'
  ];
}

export function toCbomXml(report) {
  const bom = toCbom(report);
  const lines = ['<?xml version="1.0" encoding="UTF-8"?>', '<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">'];
  if (bom.components.length) {
    lines.push('  <components>');
    for (const component of bom.components) {
      lines.push('    <component type="cryptographic-asset" bom-ref="' + escapeXml(component['bom-ref']) + '">',
        '      <name>' + escapeXml(component.name) + '</name>',
        ...properties(component.properties, '      '),
        '      <cryptoProperties>', '        <assetType>algorithm</assetType>');
      const primitive = component.cryptoProperties.algorithmProperties?.primitive;
      if (primitive) {
        lines.push('        <algorithmProperties>', '          <primitive>' + escapeXml(primitive) + '</primitive>', '        </algorithmProperties>');
      }
      lines.push('      </cryptoProperties>', '    </component>');
    }
    lines.push('  </components>');
  }
  lines.push(...properties(bom.properties, '  '), '</bom>', '');
  return lines.join('\n');
}
