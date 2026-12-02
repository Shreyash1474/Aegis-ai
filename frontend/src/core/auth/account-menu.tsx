import { useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { LuShieldCheck, LuLogOut } from 'react-icons/lu'
import { logout } from './auth.api'
import { useAuthStore } from './auth.store'
import styles from './account-menu.module.scss'

export function AccountMenu() {
  const user = useAuthStore((state) => state.user)
  const queryClient = useQueryClient()

  const dialogRef = useRef<HTMLDialogElement>(null)
  const busyRef = useRef(false)

  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  function openConfirmation() {
    if (busyRef.current) return

    setError('')
    dialogRef.current?.showModal()
  }

  function closeConfirmation() {
    if (busyRef.current) return

    dialogRef.current?.close()
    setError('')
  }

  async function handleLogout() {
    if (busyRef.current) return

    busyRef.current = true
    setLoading(true)
    setError('')

    try {
      await logout()
      await queryClient.cancelQueries()
      queryClient.clear()

      dialogRef.current?.close()

      useAuthStore.getState().setAnonymous()

      window.location.replace('/login')
    } catch {
      setError('Logout failed. Please retry.')
      setLoading(false)
      busyRef.current = false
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
        onClick={openConfirmation}
        disabled={loading}
        aria-label="Sign out"
        aria-haspopup="dialog"
        title="Sign out"
        className={styles.logout}
      >
        <LuLogOut />
        <span>{loading ? 'Signing out...' : 'Logout'}</span>
      </button>

      <dialog
        ref={dialogRef}
        className={styles.confirmDialog}
        aria-labelledby="logout-dialog-title"
        aria-describedby="logout-dialog-description"
        aria-busy={loading}
        onCancel={(event) => {
          event.preventDefault()
          closeConfirmation()
        }}
      >
        <div className={styles.confirmIcon}>
          <LuLogOut size={26} />
        </div>

        <span className={styles.confirmBrand}>
          AEGIS-AI / SECURE SESSION
        </span>

        <h2 id="logout-dialog-title">
          Confirm logout
        </h2>

        <p id="logout-dialog-description">
          Are you sure you want to log out of AEGIS-AI?
          Your current session will be securely terminated.
        </p>

        {error && (
          <p className={styles.confirmError} role="alert">
            {error}
          </p>
        )}

        <div className={styles.confirmActions}>
          <button
            type="button"
            className={styles.cancelButton}
            onClick={closeConfirmation}
            disabled={loading}
            autoFocus
          >
            Cancel
          </button>

          <button
            type="button"
            className={styles.confirmButton}
            onClick={handleLogout}
            disabled={loading}
          >
            <LuLogOut size={16} />
            {loading ? 'Signing out...' : 'Log out'}
          </button>
        </div>
      </dialog>
    </div>
  )
}
