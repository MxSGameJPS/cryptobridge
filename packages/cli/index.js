import { resolve } from 'node:path';
import { scan } from '../scanner/index.js';
import { evaluate, policy } from '../policy/index.js';
import { inventory } from '../inventory/index.js';
import { plan } from '../migration/index.js';
import { capabilities } from '../providers/index.js';

const [command, root = '.', ...extra] = process.argv.slice(2);

try {
  if (extra.length) throw new Error('Unexpected arguments');
  if (command === 'capabilities') {
    console.log(JSON.stringify(capabilities(), null, 2));
  } else if (command === 'scan' || command === 'plan') {
    const target = resolve(root);
    const result = await scan(target);
    const dependencies = await inventory(target);
    const report = {
      schemaVersion: '1.1',
      policyVersion: policy.version,
      findings: evaluate(result.findings),
      operations: evaluate(result.operations),
      semanticSkipped: result.semanticSkipped,
      skipped: result.skipped,
      coverage: result.coverage,
      inventory: dependencies,
      ...(command === 'plan' ? { migration: plan([...result.findings, ...result.operations.filter(item => item.algorithm !== null)]) } : {}),
      limitations: 'Lexical indicators, selected static call evidence and npm metadata; not a security verdict.'
    };

    console.log(JSON.stringify(report, null, 2));
    if (result.skipped.length || result.semanticSkipped.length || result.coverage.truncated || dependencies.warnings.length) {
      process.exitCode = 2;
    }
  } else {
    throw new Error('Usage: node packages/cli/index.js scan|plan [directory] or capabilities');
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}
