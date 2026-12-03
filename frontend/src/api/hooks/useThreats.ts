import { useAuthStore } from '@/core/auth/auth.store'
// ===================
// © AngelaMos | 2026
// useThreats.ts
//
// TanStack Query hooks for threat event listing and detail
//
// useThreats accepts optional ThreatParams (limit, offset,
// severity, source_ip, since, until) with PAGINATION
// defaults, queries API_ENDPOINTS.THREATS.LIST, and
// validates through ThreatListSchema using the frequent
// strategy. useThreat fetches a single threat by id from
// API_ENDPOINTS.THREATS.BY_ID, validates through
// ThreatEventSchema, and is disabled when id is null.
// Connects to api/types/threats.types, core/api, config,
// pages/threats
// ===================

import { useQuery } from '@tanstack/react-query'
import type { ThreatEvent, ThreatList } from '@/api/types'
import { ThreatEventSchema, ThreatListSchema } from '@/api/types'
import { API_ENDPOINTS, PAGINATION, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'

interface ThreatParams {
  limit?: number
  offset?: number
  severity?: 'HIGH' | 'MEDIUM' | 'LOW'
  source_ip?: string
  since?: string
  until?: string
  mapped_only?: boolean
}

export function useThreats(params: ThreatParams = {}) {
  const user = useAuthStore((state) => state.user)
  const queryParams = {
    limit: params.limit ?? PAGINATION.DEFAULT_LIMIT,
    offset: params.offset ?? 0,
    ...params,
  }

  return useQuery<ThreatList>({
    queryKey: [...QUERY_KEYS.THREATS.LIST(queryParams), user?.id],
    queryFn: async ({ signal }) => {
      const { data } = await apiClient.get<unknown>(API_ENDPOINTS.THREATS.LIST, {
        params: queryParams,
        signal,
      })
      return ThreatListSchema.parse(data)
    },
    ...QUERY_STRATEGIES.frequent,
    enabled: !!user && ['admin', 'analyst'].includes(user.role),
    gcTime: 0,
    retry: false,
    placeholderData: undefined,
  })
}

export function useThreat(id: string | null) {
  const user = useAuthStore((state) => state.user)
  return useQuery<ThreatEvent>({
    queryKey: [...QUERY_KEYS.THREATS.BY_ID(id ?? ''), user?.id],
    queryFn: async ({ signal }) => {
      const { data } = await apiClient.get<unknown>(
        API_ENDPOINTS.THREATS.BY_ID(id as string),
        { signal },
      )
      return ThreatEventSchema.parse(data)
    },
    ...QUERY_STRATEGIES.standard,
    enabled: id !== null && !!user && ['admin', 'analyst'].includes(user.role),
    gcTime: 0,
    retry: false,
    placeholderData: undefined,
  })
}
