import { useMutation, useQuery } from '@tanstack/react-query'
import type {
  IncidentsResponse,
  AnalysisResponse,
} from '@/api/types/incidents.types'
import { API_ENDPOINTS } from '@/config'
import { apiClient, type ApiError } from '@/core/api'

export function useIncidents() {
  return useQuery<IncidentsResponse>({
    queryKey: ['incidents'],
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
  return useMutation<AnalysisResponse, ApiError, string>({
    mutationFn: async (incidentId) => {
      const { data } = await apiClient.post<AnalysisResponse>(
        API_ENDPOINTS.INCIDENTS.ANALYZE(incidentId),
        null,
        {
          timeout: 75000,
        },
      )
      return data
    },
    retry: false,
    gcTime: 0,
  })
}
