export type DependencyKind = 'dependencies' | 'optionalDependencies' | 'devDependencies' | 'peerDependencies';
export type GraphDependencyKind = DependencyKind | 'workspaces';
export interface UnresolvedEdge { from: string; name: string; kind: GraphDependencyKind }
export interface DependencyEdge extends UnresolvedEdge { to: string }
export interface DependencyGraph {
  nodes: string[]; edges: DependencyEdge[]; unresolved: UnresolvedEdge[];
  unsupported: string[]; scope: string;
}
export interface DependencyTrace { location: string; path: string[]; reachable: boolean }
export function dependencyGraph(lock: unknown): DependencyGraph;
export function traceDependencies(graph: DependencyGraph, targets: readonly string[]): DependencyTrace[];
