import { createReportExecutor } from './executor.js';
import { createReportProtocol } from './protocol.js';
import { serveReportProtocol } from './framing.js';

function configuration(args) {
  let root;
  let timeoutMs;
  const reports = [];
  for (let i = 0; i < args.length; i++) {
    const flag = args[i];
    const value = args[++i];
    if (!value || value.startsWith('--')) throw new Error('Invalid configuration');
    if (flag === '--workspace' && root === undefined) root = value;
    else if (flag === '--timeout-ms' && timeoutMs === undefined && /^\d+$/.test(value)) timeoutMs = Number(value);
    else if (flag === '--report' && reports.length < 32) {
      const separator = value.indexOf('=');
      if (separator < 1) throw new Error('Invalid report registration');
      reports.push({ id: value.slice(0, separator), path: value.slice(separator + 1) });
    } else throw new Error('Invalid configuration');
  }
  return { root, options: { reports, ...(timeoutMs === undefined ? {} : { timeoutMs }) } };
}

try {
  const { root, options } = configuration(process.argv.slice(2));
  const executor = await createReportExecutor(root, options);
  await serveReportProtocol(process.stdin, process.stdout, createReportProtocol(executor));
} catch {
  process.stderr.write('CryptoBridge local MCP stopped: configuration or transport unavailable.\n');
  process.exitCode = 1;
}
