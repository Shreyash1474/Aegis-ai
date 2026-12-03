import { useEffect } from 'react'
import { SessionMonitor } from './session-monitor'
import { Navigate, Outlet } from 'react-router-dom'
import { LuShieldCheck, LuLoaderCircle } from 'react-icons/lu'
import { getCurrentUser } from './auth.api'
import { useAuthStore } from './auth.store'
import styles from './auth.guard.module.scss'

export function AuthGuard() {
  const status = useAuthStore((state) => state.status)
  const setUser = useAuthStore((state) => state.setUser)
  const setAnonymous = useAuthStore((state) => state.setAnonymous)
  const setUnavailable = useAuthStore((state) => state.setUnavailable)
  const setChecking = useAuthStore((state) => state.setChecking)

  useEffect(() => {
    if (status !== 'checking') return

    const controller = new AbortController()

    getCurrentUser(controller.signal)
      .then((user) => {
        if (!controller.signal.aborted) {
          setUser(user)
        }
      })
      .catch((error) => {
        if (controller.signal.aborted) return

        if (error?.statusCode === 401) {
          setAnonymous()
        } else {
          setUnavailable()
        }
      })

    return () => controller.abort()
  }, [status, setUser, setAnonymous, setUnavailable])

  if (status === 'checking') {
    return (
      <main className={styles.screen}>
        <LuShieldCheck className={styles.shield} />
        <h1>AEGIS-AI</h1>
        <div className={styles.message} role="status">
          <LuLoaderCircle className={styles.spinner} />
          Verifying secure session...
        </div>
      </main>
    )
  }

  if (status === 'unavailable') {
    return (
      <main className={styles.screen}>
        <LuShieldCheck className={styles.shield} />
        <h1>Connection unavailable</h1>
        <p>Unable to verify your secure session.</p>
        <button type="button" onClick={setChecking}>
          Retry connection
        </button>
      </main>
    )
  }

  if (status === 'anonymous') {
    return <Navigate to="/login" replace />
  }

  return (
    <>
      <SessionMonitor />
      <Outlet />
    </>
  )
}
