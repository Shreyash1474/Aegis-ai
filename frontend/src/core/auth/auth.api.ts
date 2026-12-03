import { z } from 'zod'
import { apiClient } from '@/core/api/api.config'

export const authenticatedUserSchema = z.object({
  id: z.string().uuid(),
  username: z.string(),
  role: z.enum(['admin', 'analyst', 'demo']),
  is_active: z.boolean(),
})

export type AuthenticatedUser = z.infer<
  typeof authenticatedUserSchema
>

const loginResponseSchema = z.object({
  message: z.string(),
  user: authenticatedUserSchema,
})

export async function login(
  username: string,
  password: string,
): Promise<AuthenticatedUser> {
  const response = await apiClient.post('/auth/login', {
    username,
    password,
  })

  return loginResponseSchema.parse(response.data).user
}

export async function getCurrentUser(
  signal?: AbortSignal,
): Promise<AuthenticatedUser> {
  const response = await apiClient.get('/auth/me', {
    signal,
  })

  return authenticatedUserSchema.parse(response.data)
}

export async function logout(): Promise<void> {
  await apiClient.post('/auth/logout')
}

export interface RegistrationData {
  full_name: string
  email: string
  username: string
  password: string
  confirm_password: string
}

const registrationStatusSchema = z.object({
  enabled: z.boolean(),
})

const registrationResponseSchema = z.object({
  message: z.string(),
})

export async function getRegistrationStatus(
  signal?: AbortSignal,
): Promise<boolean> {
  const response = await apiClient.get(
    '/auth/registration-status',
    { signal },
  )

  return registrationStatusSchema.parse(
    response.data,
  ).enabled
}

export async function registerAccount(
  data: RegistrationData,
): Promise<string> {
  const response = await apiClient.post(
    '/auth/register',
    data,
  )

  return registrationResponseSchema.parse(
    response.data,
  ).message
}


const sessionStatusSchema = z.object({
  remaining_seconds: z.number().int().positive(),
})

export async function getSessionStatus(
  signal?: AbortSignal,
): Promise<number> {
  const response = await apiClient.get('/auth/session', {
    signal,
  })

  return sessionStatusSchema.parse(
    response.data,
  ).remaining_seconds
}

export async function refreshSession(
  signal?: AbortSignal,
): Promise<number> {
  const response = await apiClient.post(
    '/auth/activity',
    undefined,
    { signal },
  )

  return sessionStatusSchema.parse(
    response.data,
  ).remaining_seconds
}
