import type { Report } from './types.js';
export function toCbomXml(report: Pick<Report, 'schemaVersion' | 'operations'> & Partial<Report>): string;
