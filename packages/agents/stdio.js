import { createReportExecutor } from './executor.js';
import { createReportProtocol } from './protocol.js';
import { serveReportProtocol } from './framing.js';

function configuration(args) {
  let root;
  let policyPath;
  let timeoutMs;
  let scanTimeoutMs;
  let idleTimeoutMs;
  let sessionTimeoutMs;
  const reports = [];
  const projects = [];
  const cbomReportIds = [];
  for (let i = 0; i < args.length; i++) {
    const flag = args[i];
    const value = args[++i];
    if (!value || value.startsWith('--')) throw new Error('Invalid configuration');
    if (flag === '--workspace' && root === undefined) root = value;
    else if (flag === '--policy' && policyPath === undefined) policyPath = value;
    else if (flag === '--timeout-ms' && timeoutMs === undefined && /^\d+$/.test(value)) timeoutMs = Number(value);
    else if (flag === '--scan-timeout-ms' && scanTimeoutMs === undefined && /^\d+$/.test(value)) scanTimeoutMs = Number(value);
    else if (flag === '--idle-timeout-ms' && idleTimeoutMs === undefined && /^\d+$/.test(value)) idleTimeoutMs = Number(value);
    else if (flag === '--session-timeout-ms' && sessionTimeoutMs === undefined && /^\d+$/.test(value)) sessionTimeoutMs = Number(value);
    else if (flag === '--allow-cbom' && cbomReportIds.length < 32) cbomReportIds.push(value);
    else if ((flag === '--report' && reports.length < 32) || (flag === '--project' && projects.length < 32)) {
      const separator = value.indexOf('=');
      if (separator < 1) throw new Error('Invalid registration');
      (flag === '--report' ? reports : projects).push({ id: value.slice(0, separator), path: value.slice(separator + 1) });
    } else throw new Error('Invalid configuration');
  }
  return { root, options: { reports, projects, cbomReportIds, ...(scanTimeoutMs === undefined ? {} : { scanTimeoutMs }), ...(timeoutMs === undefined ? {} : { timeoutMs }),
    ...(policyPath === undefined ? {} : { policyPath }) },
    transport: { idleTimeoutMs, sessionTimeoutMs } };
}

try {
  const { root, options, transport } = configuration(process.argv.slice(2));
  const executor = await createReportExecutor(root, options);
  await serveReportProtocol(process.stdin, process.stdout, createReportProtocol(executor), transport);
} catch {
  process.stderr.write('CryptoBridge local MCP stopped: configuration or transport unavailable.\n');
  process.exitCode = 1;
}
