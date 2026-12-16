import type { DependencyKind, DependencyTrace } from './graph.js';
export interface DeclaredDependency { name: string; range: string; section: DependencyKind; status: 'review-usage'; workspace?: string }
export interface ResolvedDependency { name: string; version: string; location: string; status: 'review-usage' }
export interface LockfilePackage { name: string; version: string; file: 'yarn.lock' | 'pnpm-lock.yaml' | 'bun.lock'; status: 'review-usage' }
export interface ClassicLockfileGraph {
  file: 'yarn.lock'; format: 'classic-v1'; scope: string; status: 'partial';
  recordCount: number; edgeCount: number; unresolvedCount: number; unsupportedCount: number;
  traces: { name: string; version: string; descriptor: string; path: string[]; reachable: boolean }[];
}
export type ModernLockfileGraph = Omit<ClassicLockfileGraph, 'format'> & { format: 'modern-v8' };
export type PnpmLockfileGraph = Omit<ClassicLockfileGraph, 'file' | 'format'> & { file: 'pnpm-lock.yaml'; format: 'pnpm-v9' };
export type BunLockfileGraph = Omit<ClassicLockfileGraph, 'file' | 'format'> & { file: 'bun.lock'; format: 'bun-text-v1' };
export interface Inventory {
  dependencies: DeclaredDependency[];
  resolved: ResolvedDependency[];
  lockfilePackages?: LockfilePackage[];
  lockfileGraphs?: (ClassicLockfileGraph | ModernLockfileGraph | PnpmLockfileGraph | BunLockfileGraph)[];
  warnings: string[];
  incomplete?: true;
  workspaces: string[];
  lockfiles: { file: string; status: 'parsed' | 'partial' | 'unsupported' | 'unreadable' | 'superseded' }[];
  graph: null | { packageCount: number; edgeCount: number; unresolvedCount: number; unsupportedCount: number; traces: DependencyTrace[]; scope: string };
}
export interface InventoryOptions { maxDurationMs?: number }
export function inventory(root: string, options?: InventoryOptions): Promise<Inventory>;
