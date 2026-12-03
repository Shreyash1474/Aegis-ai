import { z } from 'zod'

export const DataSourceSchema = z.object({
  id: z.string().uuid(),
  name: z.string(),
  hostname: z.string(),
  source_type: z.enum(['nginx', 'custom']),
  is_active: z.boolean(),
  created_at: z.string(),
  last_seen_at: z.string().nullable(),
})

export const DataSourceListSchema = z.object({
  sources: z.array(DataSourceSchema),
  total: z.number().int().nonnegative(),
  limit: z.number(),
  offset: z.number(),
})

export const SourceCredentialSchema = z.object({
  source: DataSourceSchema,
  integration_key: z.string().regex(
    /^aegis_src_[A-Za-z0-9_-]{43}$/
  ),
})

export type DataSource = z.infer<typeof DataSourceSchema>

export type SourceCredential = z.infer<
  typeof SourceCredentialSchema
>

export interface CreateSourceInput {
  name: string
  hostname: string
  source_type: 'nginx' | 'custom'
}
