import { z } from 'zod'

export const PhishingIndicatorSchema = z.object({
  name: z.string(),
  weight: z.number().int().min(0).max(100),
  description: z.string(),
})

export const PhishingResponseSchema = z.object({
  hostname: z.string(),
  risk_score: z.number().int().min(0).max(100),
  severity: z.enum(['LOW', 'MEDIUM', 'HIGH']),
  indicators: z.array(PhishingIndicatorSchema),
  analysis_type: z.literal('lexical'),
  network_accessed: z.literal(false),
  limitations: z.array(z.string()),
})

export type PhishingResponse = z.infer<
  typeof PhishingResponseSchema
>
