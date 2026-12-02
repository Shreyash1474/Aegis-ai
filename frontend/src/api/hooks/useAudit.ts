import { useQuery } from '@tanstack/react-query'
import { apiClient } from '@/core/api/api.config'
import { useAuthStore } from '@/core/auth/auth.store'
import {
  AuditListSchema,
  AuditSummarySchema,
  AuditSuppressionSchema,
  type AuditParams,
} from '@/api/types/audit.types'

export function useAuditEvents(params: AuditParams) {
  const user = useAuthStore((state) => state.user)

  return useQuery({
    queryKey: ['audit', user?.id, 'events', params],
    enabled: user?.role === 'admin',
    queryFn: async ({ signal }) => {
      const { data } = await apiClient.get('/audit/events', {
        params,
        signal,
      })

      return AuditListSchema.parse(data)
    },
    staleTime: 15000,
    gcTime: 0,
    retry: false,
    refetchOnWindowFocus: false,
  })
}

export function useAuditSummary(hours: number) {
  const user = useAuthStore((state) => state.user)

  return useQuery({
    queryKey: ['audit', user?.id, 'summary', hours],
    enabled: user?.role === 'admin',
    queryFn: async ({ signal }) => {
      const { data } = await apiClient.get('/audit/summary', {
        params: { hours },
        signal,
      })

      return AuditSummarySchema.parse(data)
    },
    staleTime: 15000,
    gcTime: 0,
    retry: false,
    refetchOnWindowFocus: false,
  })
}


export function useAuditSuppression() {
  const user = useAuthStore((state) => state.user)

  return useQuery({
    queryKey: ['audit', user?.id, 'suppression'],
    enabled: user?.role === 'admin',
    queryFn: async ({ signal }) => {
      const { data } = await apiClient.get(
        '/audit/suppression',
        { signal },
      )

      return AuditSuppressionSchema.parse(data)
    },
    staleTime: 15000,
    gcTime: 0,
    retry: false,
    refetchOnWindowFocus: false,
  })
}
