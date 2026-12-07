import type { CbomOptions } from './cbom.js';
import type { Report } from './types.js';
export function toCbomXml(report: Pick<Report, 'schemaVersion' | 'operations'> & Partial<Report>, options?: CbomOptions): string;
