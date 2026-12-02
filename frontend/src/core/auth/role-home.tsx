import { lazy, Suspense } from 'react'
import { Navigate } from 'react-router-dom'
import { useAuthStore } from './auth.store'

const AdminDashboard = lazy(() =>
  import('@/pages/dashboard').then((module) => ({
    default: module.Component,
  })),
)

const UserDashboard = lazy(() =>
  import('@/pages/workspace').then((module) => ({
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
      {user.role === 'admin' ? (
        <AdminDashboard />
      ) : user.role === 'analyst' ? (
        <UserDashboard />
      ) : (
        <div>
          <h2>Demo workspace</h2>
          <p>The isolated demonstration is being prepared.</p>
        </div>
      )}
    </Suspense>
  )
}
