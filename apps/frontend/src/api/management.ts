// Screen response types come from the backend OpenAPI snapshot.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiGet, request, ApiError, type Query } from './client';
import type { components } from './schema.gen';

type Models = components['schemas'];
export type Json = Models['OpenApiDocumentView'];
export type RulesSnapshot = Models['RulesView'];
export type Source = Models['ConnectionView'];
export type Scan = Models['ScanView'];
export type ScanDetail = Models['ScanDetailView'];
export type Specification = Models['SpecificationView'];
export type Analyses = Models['AnalysesView'];
export type Decision = Models['DecisionView'];
export type AnalysisDetail = Models['AnalysisDetailView'];
export type SensitiveCatalog = Models['SensitiveCatalogView'];
export type Inventories = Models['CodeInventoriesView'];
export type Connections = Models['ConnectionsView'];
export type DeploymentRepository = Models['DeploymentRepositoryInput'];
export type Repositories = Models['RepositoriesView'];
export type CiWorkflow = Models['CiWorkflowView'];
export type CodeScanAuth = Models['CodeScanAuthView'];
export type Scans = Models['ScansView'];
export type Specifications = Models['SpecificationsView'];

export function useManagement<T>(path: string, query?: Query, enabled = true, poll = false) {
  return useQuery({ queryKey: ['management', path, query], enabled,
    queryFn: ({ signal }) => apiGet<T>(path, query, signal), refetchInterval: poll ? 4000 : false });
}

export function useManagementWrite<T = Json>(method: string, path: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (body?: unknown) => (await request<T>(method, path, { body })).data,
    onSuccess: () => client.invalidateQueries({ queryKey: ['management'] }),
    onError: error => { if (error instanceof ApiError && error.status === 409) void client.invalidateQueries({ queryKey: ['management'] }); },
  });
}
