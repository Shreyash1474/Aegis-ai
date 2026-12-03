import { useEffect, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { LuShieldAlert } from 'react-icons/lu'
import {
  getSessionStatus,
  refreshSession,
  logout,
} from './auth.api'
import { useAuthStore } from './auth.store'
import styles from './session-monitor.module.scss'

const WARNING_SECONDS = 60
const ACTIVITY_INTERVAL = 15_000

export function SessionMonitor() {
  const userId = useAuthStore((state) => state.user?.id)
  const queryClient = useQueryClient()

  const dialogRef = useRef<HTMLDialogElement>(null)
  const stayRef = useRef<() => void>(() => {})
  const logoutRef = useRef<() => void>(() => {})

  const [remaining, setRemaining] = useState<number | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!userId) return

    const controller = new AbortController()

    let deadline: number | null = null
    let lastRefresh = 0
    let pending = false
    let ending = false
    let disposed = false
    let activityPending = false

    const current = () =>
      !disposed &&
      !ending &&
      useAuthStore.getState().user?.id === userId

    function updateDeadline(seconds: number, started: number) {
      if (!current()) return

      deadline = started + seconds * 1000
      setRemaining(
        Math.max(0, Math.ceil((deadline - Date.now()) / 1000)),
      )
    }

    async function endSession(revoke: boolean) {
      if (!current()) return

      ending = true
      controller.abort()

      useAuthStore.getState().setAnonymous()
      void queryClient.cancelQueries()
      queryClient.clear()

      if (revoke) {
        try {
          await logout()
        } catch {
          // Local access is removed even if the network is unavailable.
        }
      }

      window.location.replace('/login')
    }

    async function synchronize(extend: boolean) {
      if (!current() || pending) return

      pending = true
      const started = Date.now()

      if (extend) {
        setBusy(true)
        lastRefresh = started
      }

      try {
        const seconds = extend
          ? await refreshSession(controller.signal)
          : await getSessionStatus(controller.signal)

        updateDeadline(seconds, started)

        if (current()) setError('')
      } catch (failure) {
        if (!current()) return

        if (
          typeof failure === 'object' &&
          failure !== null &&
          'statusCode' in failure &&
          failure.statusCode === 401
        ) {
          void endSession(false)
        } else {
          setError('Unable to verify session. Please retry.')
        }
      } finally {
        pending = false

        if (current()) setBusy(false)
      }
    }

    function onActivity(event: Event) {
      if (!event.isTrusted || !current()) return
      if (document.visibilityState !== 'visible') return
      if (deadline === null) return

      if (deadline - Date.now() <= WARNING_SECONDS * 1000) {
        return
      }

      activityPending = true
    }

    function onVisibility() {
      if (document.visibilityState === 'visible') {
        void synchronize(false)
      } else {
        activityPending = false
      }
    }

    stayRef.current = () => {
      void synchronize(true)
    }

    logoutRef.current = () => {
      void endSession(true)
    }

    void synchronize(false)

    const timer = window.setInterval(() => {
      if (!current()) return

      if (deadline === null) {
        void synchronize(false)
        return
      }

      const seconds = Math.max(
        0,
        Math.ceil((deadline - Date.now()) / 1000),
      )

      setRemaining(seconds)

      if (seconds === 0) {
        void endSession(false)
        return
      }

      if (
        activityPending &&
        seconds > WARNING_SECONDS &&
        !pending &&
        document.visibilityState === 'visible' &&
        Date.now() - lastRefresh >= ACTIVITY_INTERVAL
      ) {
        activityPending = false
        void synchronize(true)
      }
    }, 1000)

    const statusTimer = window.setInterval(() => {
      void synchronize(false)
    }, 30_000)

    const events = [
      'pointerdown',
      'pointermove',
      'keydown',
      'wheel',
      'touchstart',
    ]

    events.forEach((name) => {
      window.addEventListener(name, onActivity, {
        passive: true,
      })
    })

    document.addEventListener(
      'visibilitychange',
      onVisibility,
    )

    return () => {
      disposed = true
      controller.abort()
      window.clearInterval(timer)
      window.clearInterval(statusTimer)

      events.forEach((name) => {
        window.removeEventListener(name, onActivity)
      })

      document.removeEventListener(
        'visibilitychange',
        onVisibility,
      )
    }
  }, [userId, queryClient])

  const warning =
    remaining !== null &&
    remaining > 0 &&
    remaining <= WARNING_SECONDS

  useEffect(() => {
    const dialog = dialogRef.current

    if (!dialog) return

    if (warning && !dialog.open) {
      dialog.showModal()
    } else if (!warning && dialog.open) {
      dialog.close()
    }
  }, [warning])

  if (!userId) return null

  return (
    <dialog
      ref={dialogRef}
      className={styles.dialog}
      aria-labelledby="session-warning-title"
      onCancel={(event) => event.preventDefault()}
    >
      <div className={styles.icon}>
        <LuShieldAlert size={30} />
      </div>

      <span className={styles.brand}>
        AEGIS-AI / SESSION SECURITY
      </span>

      <h2 id="session-warning-title">
        Session expiring soon
      </h2>

      <p>
        Your secure session is about to expire.
        Stay signed in to continue working.
      </p>

      <div className={styles.countdown}>
        {String(Math.floor((remaining ?? 0) / 60)).padStart(2, '0')}
        :
        {String((remaining ?? 0) % 60).padStart(2, '0')}
      </div>

      <progress
        className={styles.progress}
        max={60}
        value={remaining ?? 0}
        aria-label="Remaining session time"
      />

      {error && <p role="alert">{error}</p>}

      <div className={styles.actions}>
        <button
          type="button"
          onClick={() => logoutRef.current()}
        >
          Log out
        </button>

        <button
          type="button"
          className={styles.primary}
          disabled={busy}
          onClick={() => stayRef.current()}
        >
          {busy ? 'Verifying...' : 'Stay signed in'}
        </button>
      </div>
    </dialog>
  )
}
