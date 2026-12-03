import { useAuthStore } from '@/core/auth/auth.store'
import { useMutation, useQuery } from '@tanstack/react-query'
import type {
  IncidentsResponse,
  AnalysisResponse,
} from '@/api/types/incidents.types'
import { API_ENDPOINTS } from '@/config'
import { apiClient, type ApiError } from '@/core/api'

export function useIncidents() {
  const user = useAuthStore((state) => state.user)
  return useQuery<IncidentsResponse>({
    queryKey: ['incidents', user?.id],
    enabled: !!user && ['admin', 'analyst'].includes(user.role),
    queryFn: async ({ signal }) => {
      const { data } = await apiClient.get<IncidentsResponse>(
        API_ENDPOINTS.INCIDENTS.LIST,
        {
          signal,
        },
      )
      return data
    },
    staleTime: 30000,
    gcTime: 0,
    retry: false,
    refetchOnWindowFocus: false,
  })
}

export function useAnalyzeIncident() {
  const user = useAuthStore((state) => state.user)
  return useMutation<AnalysisResponse, ApiError, string>({
    mutationKey: ['incident-analysis', user?.id],
    mutationFn: async (incidentId) => {
      const owner = user?.id
      if (!owner || useAuthStore.getState().user?.id !== owner) {
        throw new Error('Workspace session changed')
      }
      const { data } = await apiClient.post<AnalysisResponse>(
        API_ENDPOINTS.INCIDENTS.ANALYZE(incidentId),
        null,
        {
          timeout: 75000,
        },
      )
      if (useAuthStore.getState().user?.id !== owner) {
        throw new Error('Workspace session changed')
      }
      return data
    },
    retry: false,
    gcTime: 0,
  })
}
