import { Navigate, Outlet } from 'react-router-dom'
import { useAuthStore } from './auth.store'

type Role = 'admin' | 'analyst' | 'demo'

interface RoleGuardProps {
  allowed: readonly Role[]
}

export function RoleGuard({ allowed }: RoleGuardProps) {
  const user = useAuthStore((state) => state.user)

  if (!user) {
    return <Navigate to="/login" replace />
  }

  if (!allowed.includes(user.role)) {
    return <Navigate to="/" replace />
  }

  return <Outlet />
}
