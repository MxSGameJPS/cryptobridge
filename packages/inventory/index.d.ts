import type { DependencyKind, DependencyTrace } from './graph.js';
export interface DeclaredDependency { name: string; range: string; section: DependencyKind; status: 'review-usage'; workspace?: string }
export interface ResolvedDependency { name: string; version: string; location: string; status: 'review-usage' }
export interface LockfilePackage { name: string; version: string; file: 'yarn.lock' | 'pnpm-lock.yaml' | 'bun.lock'; status: 'review-usage' }
export interface Inventory {
  dependencies: DeclaredDependency[];
  resolved: ResolvedDependency[];
  lockfilePackages?: LockfilePackage[];
  warnings: string[];
  workspaces: string[];
  lockfiles: { file: string; status: 'parsed' | 'partial' | 'unsupported' | 'unreadable' | 'superseded' }[];
  graph: null | { packageCount: number; edgeCount: number; unresolvedCount: number; unsupportedCount: number; traces: DependencyTrace[]; scope: string };
}
export function inventory(root: string): Promise<Inventory>;
