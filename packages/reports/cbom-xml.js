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

export function toCbomXml(report, options = {}) {
  const bom = toCbom(report, options);
  const lines = ['<?xml version="1.0" encoding="UTF-8"?>',
    '<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1"' + (bom.serialNumber ? ' serialNumber="' + escapeXml(bom.serialNumber) + '"' : '') + '>', '  <metadata>'];
  if (bom.metadata.timestamp) lines.push('    <timestamp>' + escapeXml(bom.metadata.timestamp) + '</timestamp>');
  lines.push('    <tools>', '      <components>');
  for (const tool of bom.metadata.tools.components) {
    lines.push('        <component type="application">', '          <name>' + escapeXml(tool.name) + '</name>',
      '          <version>' + escapeXml(tool.version) + '</version>', '        </component>');
  }
  lines.push('      </components>', '    </tools>', '  </metadata>');
  if (bom.components.length) {
    lines.push('  <components>');
    for (const component of bom.components) {
      lines.push('    <component type="cryptographic-asset" bom-ref="' + escapeXml(component['bom-ref']) + '">',
        '      <name>' + escapeXml(component.name) + '</name>', ...properties(component.properties, '      '));
      if (component.evidence) {
        lines.push('      <evidence>', '        <occurrences>');
        for (const occurrence of component.evidence.occurrences) {
          lines.push('          <occurrence>', '            <location>' + escapeXml(occurrence.location) + '</location>');
          if (occurrence.line !== undefined) lines.push('            <line>' + occurrence.line + '</line>');
          lines.push('          </occurrence>');
        }
        lines.push('        </occurrences>', '      </evidence>');
      }
      lines.push('      <cryptoProperties>', '        <assetType>algorithm</assetType>');
      const algorithm = component.cryptoProperties.algorithmProperties;
      if (algorithm) {
        lines.push('        <algorithmProperties>');
        for (const key of ['primitive', 'parameterSetIdentifier', 'curve', 'mode']) {
          if (algorithm[key] !== undefined) lines.push('          <' + key + '>' + escapeXml(algorithm[key]) + '</' + key + '>');
        }
        lines.push('        </algorithmProperties>');
      }
      lines.push('      </cryptoProperties>', '    </component>');
    }
    lines.push('  </components>');
  }
  lines.push(...properties(bom.properties, '  '), '</bom>', '');
  return lines.join('\n');
}
