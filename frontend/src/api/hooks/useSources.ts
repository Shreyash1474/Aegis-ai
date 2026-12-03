import { useQuery } from '@tanstack/react-query'
import { apiClient } from '@/core/api/api.config'
import { useAuthStore } from '@/core/auth/auth.store'

import {
  DataSourceSchema,
  DataSourceListSchema,
  SourceCredentialSchema,
  type CreateSourceInput,
} from '../types/sources.types'

export function useSources() {
  const user = useAuthStore((state) => state.user)

  return useQuery({
    queryKey: ['sources', user?.id],
    enabled:
      user?.role === 'admin' ||
      user?.role === 'analyst',
    queryFn: async ({ signal }) => {
      const { data } = await apiClient.get('/sources', {
        params: { limit: 50, offset: 0 },
        signal,
      })

      return DataSourceListSchema.parse(data)
    },
    retry: false,
    gcTime: 0,
    staleTime: 5000,
    refetchInterval: 15000,
    refetchIntervalInBackground: false,
  })
}

export async function createSource(
  input: CreateSourceInput,
) {
  const { data } = await apiClient.post(
    '/sources',
    input,
  )

  return SourceCredentialSchema.parse(data)
}

export async function rotateSource(id: string) {
  const { data } = await apiClient.post(
    `/sources/${id}/rotate`,
  )

  return SourceCredentialSchema.parse(data)
}

export async function revokeSource(id: string) {
  const { data } = await apiClient.post(
    `/sources/${id}/revoke`,
  )

  return DataSourceSchema.parse(data)
}
