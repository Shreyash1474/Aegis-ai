import { create } from 'zustand'
import type { AuthenticatedUser } from './auth.api'

type AuthStatus =
  | 'checking'
  | 'authenticated'
  | 'anonymous'
  | 'unavailable'

interface AuthState {
  user: AuthenticatedUser | null
  status: AuthStatus
  setUser: (user: AuthenticatedUser) => void
  setAnonymous: () => void
  setChecking: () => void
  setUnavailable: () => void
}

export const useAuthStore = create<AuthState>((set) => ({
  user: null,
  status: 'checking',

  setUser: (user) =>
    set({
      user,
      status: 'authenticated',
    }),

  setAnonymous: () =>
    set({
      user: null,
      status: 'anonymous',
    }),

  setChecking: () =>
    set({
      user: null,
      status: 'checking',
    }),

  setUnavailable: () =>
    set({
      user: null,
      status: 'unavailable',
    }),
}))
