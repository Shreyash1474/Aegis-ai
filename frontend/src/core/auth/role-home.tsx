import { lazy, Suspense } from 'react'
import { Navigate } from 'react-router-dom'
import { useAuthStore } from './auth.store'

const SecurityDashboard = lazy(() =>
  import('@/pages/dashboard').then((module) => ({
    default: module.Component,
  })),
)

export function RoleHome() {
  const user = useAuthStore((state) => state.user)

  if (!user) {
    return <Navigate to="/login" replace />
  }

  return (
    <Suspense fallback={<div>Loading workspace...</div>}>
      {['admin', 'analyst'].includes(user.role) ? (
        <SecurityDashboard key={user.id + ':' + user.role} />
      ) : (
        <div>
          <h2>Demo workspace</h2>
          <p>The isolated demonstration is being prepared.</p>
        </div>
      )}
    </Suspense>
  )
}
