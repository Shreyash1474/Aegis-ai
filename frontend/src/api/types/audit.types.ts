import { z } from 'zod'

export const AuditActionSchema = z.enum([
  'auth.login',
  'auth.logout',
  'auth.register',
  'auth.access_denied',
  'models.retrain',
  'incidents.analyze',
  'users.activate',
  'users.deactivate',
  'sources.create',
  'sources.rotate',
  'sources.revoke',
  'sources.delete',
])

export const AuditOutcomeSchema = z.enum([
  'success',
  'failure',
  'denied',
  'accepted',
])

export const AuditEventSchema = z.object({
  id: z.string().uuid(),
  created_at: z.string(),
  actor_id: z.string().uuid().nullable(),
  action: AuditActionSchema,
  outcome: AuditOutcomeSchema,
  source_ip: z.string().nullable(),
  resource_type: z.string().nullable(),
  resource_id: z.string().nullable(),
  reason: z.string().nullable(),
})

export const AuditListSchema = z.object({
  events: z.array(AuditEventSchema),
  total: z.number().int().nonnegative(),
  limit: z.number().int().positive(),
  offset: z.number().int().nonnegative(),
})

export const AuditSummarySchema = z.object({
  total: z.number().int().nonnegative(),
  successful: z.number().int().nonnegative(),
  failed: z.number().int().nonnegative(),
  denied: z.number().int().nonnegative(),
  accepted: z.number().int().nonnegative(),
  failed_logins: z.number().int().nonnegative(),
  access_denied: z.number().int().nonnegative(),
  by_action: z.record(z.string(), z.number().int().nonnegative()),
})

export type AuditAction = z.infer<typeof AuditActionSchema>
export type AuditOutcome = z.infer<typeof AuditOutcomeSchema>
export type AuditEvent = z.infer<typeof AuditEventSchema>

export interface AuditParams {
  limit: number
  offset: number
  hours: number
  action?: AuditAction
  outcome?: AuditOutcome
}


export const AuditSuppressionSchema = z.object({
  available: z.boolean(),
  duplicates: z.number().int().nonnegative().nullable(),
  rate_limited: z.number().int().nonnegative().nullable(),
  total_suppressed: z.number().int().nonnegative().nullable(),
  scope: z.literal('cumulative'),
})

export type AuditSuppression = z.infer<
  typeof AuditSuppressionSchema
>
