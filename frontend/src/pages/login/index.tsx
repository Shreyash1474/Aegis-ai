import { useState, type FormEvent } from 'react'
import {
  LuShieldCheck,
  LuUserRound,
  LuLockKeyhole,
  LuEye,
  LuEyeOff,
  LuArrowRight,
  LuLoaderCircle,
  LuShieldAlert,
} from 'react-icons/lu'
import { Link, useNavigate } from 'react-router-dom'
import { login } from '@/core/auth/auth.api'
import { useAuthStore } from '@/core/auth/auth.store'
import styles from './login.module.scss'

export function Component() {
  const navigate = useNavigate()
  const setUser = useAuthStore((state) => state.setUser)

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()

    if (loading) return

    setError('')
    setLoading(true)

    try {
      const user = await login(username.trim(), password)

      setPassword('')
      setUser(user)
      navigate('/', { replace: true })
    } catch (err) {
      const status = (err as { statusCode?: number })?.statusCode

      if (status === 401) {
        setError('Invalid username or password.')
      } else if (status === 429) {
        setError('Too many attempts. Please wait before retrying.')
      } else if (status === 403) {
        setError('Request rejected by security policy.')
      } else {
        setError('Authentication service unavailable. Please try again.')
      }

      setPassword('')
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className={styles.page}>
      <div className={styles.grid} aria-hidden="true" />

      <section className={styles.intelligence}>
        <div className={styles.radar} aria-hidden="true">
          <div className={styles.ringOuter} />
          <div className={styles.ringMiddle} />
          <div className={styles.ringInner} />
          <div className={styles.sweep} />
          <div className={styles.shield}>
            <LuShieldCheck />
          </div>
        </div>

        <div className={styles.platformLabel}>
          INTELLIGENT CYBER DEFENSE
        </div>

        <h1>AEGIS<span>-AI</span></h1>

        <p className={styles.description}>
          Detect threats. Investigate incidents.
          Defend intelligently.
        </p>

        <div className={styles.capabilities}>
          <span>Threat Detection</span>
          <span>AI Intelligence</span>
          <span>Incident Response</span>
        </div>
      </section>

      <section className={styles.loginCard}>
        <div className={styles.cardTop}>
          <LuShieldCheck />
          <span>SECURE ACCESS PORTAL</span>
        </div>

        <h2>Welcome back</h2>
        <p className={styles.subtitle}>
          Sign in to your security operations center.
        </p>

        <form onSubmit={handleSubmit} className={styles.form}>
          <label htmlFor="username">Username</label>

          <div className={styles.inputGroup}>
            <LuUserRound />
            <input
              id="username"
              name="username"
              autoComplete="username"
              placeholder="Enter your username"
              value={username}
              maxLength={128}
              onChange={(event) => setUsername(event.target.value)}
              required
              disabled={loading}
            />
          </div>

          <label htmlFor="password">Password</label>

          <div className={styles.inputGroup}>
            <LuLockKeyhole />
            <input
              id="password"
              name="password"
              type={showPassword ? 'text' : 'password'}
              autoComplete="current-password"
              placeholder="Enter your password"
              value={password}
              maxLength={128}
              onChange={(event) => setPassword(event.target.value)}
              required
              disabled={loading}
            />

            <button
              type="button"
              className={styles.visibility}
              onClick={() => setShowPassword(!showPassword)}
              aria-label={showPassword ? 'Hide password' : 'Show password'}
            >
              {showPassword ? <LuEyeOff /> : <LuEye />}
            </button>
          </div>

          {error && (
            <div className={styles.error} role="alert">
              <LuShieldAlert />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            className={styles.submit}
            disabled={loading || !username.trim() || !password}
          >
            {loading ? (
              <>
                <LuLoaderCircle className={styles.spinner} />
                Authenticating...
              </>
            ) : (
              <>
                Sign in to AEGIS-AI
                <LuArrowRight />
              </>
            )}
          </button>
        </form>

        <div className={styles.signupLink}>
          New to AEGIS-AI?
          <Link to="/register">Create an account</Link>

          <div className={styles.demoEntry}>
            <span>Want to explore before signing up?</span>
            <Link to="/demo" className={styles.demoButton}>
              Explore Live Demo
            </Link>
            <small>No account required. Simulated security data.</small>
          </div>

        </div>

        <div className={styles.securityNote}>
          <LuLockKeyhole />
          Authorized personnel only
        </div>
      </section>

      <footer className={styles.footer}>
        AEGIS-AI · Security Operations Platform
      </footer>
    </main>
  )
}
