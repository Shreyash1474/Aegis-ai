import { useMutation } from '@tanstack/react-query'
import { apiClient } from '@/core/api/api.config'
import { PhishingResponseSchema } from '../types/phishing.types'

interface PhishingRequest {
  url: string
}

export function usePhishing() {
  return useMutation({
    mutationFn: async ({ url }: PhishingRequest) => {
      const response = await apiClient.post<unknown>(
        '/phishing/analyze',
        { url },
      )

      return PhishingResponseSchema.parse(response.data)
    },
    retry: false,
    gcTime: 0,
  })
}
