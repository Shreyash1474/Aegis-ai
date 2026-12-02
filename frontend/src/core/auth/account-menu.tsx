import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { LuShieldCheck, LuLogOut } from 'react-icons/lu'
import { logout } from './auth.api'
import { useAuthStore } from './auth.store'
import styles from './account-menu.module.scss'

export function AccountMenu() {
  const user = useAuthStore((state) => state.user)
  const queryClient = useQueryClient()
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function handleLogout() {
    if (loading) return

    setLoading(true)
    setError('')

    try {
      await logout()
      await queryClient.cancelQueries()
      queryClient.clear()

      useAuthStore.getState().setAnonymous()

      window.location.replace('/login')
    } catch {
      setError('Logout failed. Please retry.')
      setLoading(false)
    }
  }

  if (!user) return null

  return (
    <div className={styles.account}>
      <div className={styles.identity}>
        <LuShieldCheck className={styles.icon} />

        <div className={styles.details}>
          <strong>{user.username}</strong>
          <span>{{
            admin: 'ADMINISTRATOR',
            analyst: 'USER',
            demo: 'DEMO VISITOR',
          }[user.role]}</span>
        </div>
      </div>

      <button
        type="button"
        onClick={handleLogout}
        disabled={loading}
        aria-label="Sign out"
        title="Sign out"
        className={styles.logout}
      >
        <LuLogOut />
        <span>{loading ? 'Signing out...' : 'Logout'}</span>
      </button>

      {error && (
        <span className={styles.error} role="alert">
          {error}
        </span>
      )}
    </div>
  )
}
