import {
  useEffect,
  useState,
  type FormEvent,
} from 'react'

import {
  LuShieldCheck,
  LuUserRound,
  LuMail,
  LuLockKeyhole,
  LuEye,
  LuEyeOff,
  LuArrowRight,
  LuLoaderCircle,
  LuShieldAlert,
  LuCircleCheck,
} from 'react-icons/lu'

import { Link } from 'react-router-dom'

import {
  getRegistrationStatus,
  registerAccount,
  type RegistrationData,
} from '@/core/auth/auth.api'

import styles from '../login/login.module.scss'
import extra from './register.module.scss'

const initialForm: RegistrationData = {
  full_name: '',
  email: '',
  username: '',
  password: '',
  confirm_password: '',
}

export function Component() {
  const [form, setForm] = useState(initialForm)
  const [enabled, setEnabled] = useState<boolean | null>(null)
  const [statusError, setStatusError] = useState(false)
  const [showPassword, setShowPassword] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  useEffect(() => {
    const controller = new AbortController()

    getRegistrationStatus(controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) {
          setEnabled(value)
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setStatusError(true)
        }
      })

    return () => controller.abort()
  }, [])

  function update(
    field: keyof RegistrationData,
    value: string,
  ) {
    setForm((previous) => ({
      ...previous,
      [field]: value,
    }))
  }

  async function handleSubmit(
    event: FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault()

    if (!enabled || loading || success) return

    setError('')

    if (form.password.length < 12) {
      setError('Password must contain at least 12 characters.')
      return
    }

    if (form.password !== form.confirm_password) {
      setError('Passwords do not match.')
      return
    }

    if (!/^[a-zA-Z0-9_.-]{3,64}$/.test(form.username.trim())) {
      setError('Enter a valid username with 3–64 characters.')
      return
    }

    setLoading(true)

    try {
      const message = await registerAccount({
        ...form,
        full_name: form.full_name.trim(),
        email: form.email.trim(),
        username: form.username.trim(),
      })

      setSuccess(message)
      setForm(initialForm)
    } catch (err) {
      const status = (err as {
        statusCode?: number
      })?.statusCode

      if (status === 409) {
        setError('Unable to register with these account details.')
      } else if (status === 429) {
        setError('Too many attempts. Please try again later.')
      } else if (status === 403) {
        setError('Registration is currently unavailable.')
      } else if (status === 400 || status === 422) {
        setError('Please check your registration details.')
      } else {
        setError('Registration service unavailable.')
      }

      setForm((previous) => ({
        ...previous,
        password: '',
        confirm_password: '',
      }))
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
          Your infrastructure. Your intelligence.
          Your security.
        </p>

        <div className={styles.capabilities}>
          <span>Threat Detection</span>
          <span>AI Investigations</span>
          <span>Infrastructure Monitoring</span>
        </div>
      </section>

      <section className={`${styles.loginCard} ${extra.card}`}>
        <div className={styles.cardTop}>
          <LuShieldCheck />
          <span>SECURE REGISTRATION</span>
        </div>

        <h2>Create your account</h2>

        <p className={styles.subtitle}>
          Join the AEGIS-AI security operations platform.
        </p>

        {statusError ? (
          <div className={styles.error} role="alert">
            <LuShieldAlert />
            Unable to check registration availability.
          </div>
        ) : enabled === null ? (
          <div className={extra.notice} role="status">
            Checking registration availability...
          </div>
        ) : !enabled ? (
          <div className={extra.notice} role="status">
            <LuLockKeyhole />
            Public registration is not open yet.
          </div>
        ) : null}

        {success ? (
          <div className={extra.success} role="status">
            <LuCircleCheck />
            <span>{success}</span>
          </div>
        ) : (
          <form
            onSubmit={handleSubmit}
            className={`${styles.form} ${extra.form}`}
          >
            <label htmlFor="full-name">Full name</label>

            <div className={styles.inputGroup}>
              <LuUserRound />
              <input
                id="full-name"
                autoComplete="name"
                placeholder="Enter your full name"
                value={form.full_name}
                minLength={2}
                maxLength={120}
                onChange={(e) => update('full_name', e.target.value)}
                disabled={!enabled || loading}
                required
              />
            </div>

            <label htmlFor="email">Email address</label>

            <div className={styles.inputGroup}>
              <LuMail />
              <input
                id="email"
                type="email"
                autoComplete="email"
                placeholder="Enter your email"
                value={form.email}
                maxLength={254}
                onChange={(e) => update('email', e.target.value)}
                disabled={!enabled || loading}
                required
              />
            </div>

            <label htmlFor="username">Username</label>

            <div className={styles.inputGroup}>
              <LuUserRound />
              <input
                id="username"
                autoComplete="username"
                placeholder="Choose a username"
                value={form.username}
                minLength={3}
                maxLength={64}
                onChange={(e) => update('username', e.target.value)}
                disabled={!enabled || loading}
                required
              />
            </div>

            <label htmlFor="password">Password</label>

            <div className={styles.inputGroup}>
              <LuLockKeyhole />
              <input
                id="password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="new-password"
                placeholder="Minimum 12 characters"
                value={form.password}
                minLength={12}
                maxLength={128}
                onChange={(e) => update('password', e.target.value)}
                disabled={!enabled || loading}
                required
              />

              <button
                type="button"
                className={styles.visibility}
                onClick={() => setShowPassword(!showPassword)}
                aria-label={showPassword ? 'Hide passwords' : 'Show passwords'}
              >
                {showPassword ? <LuEyeOff /> : <LuEye />}
              </button>
            </div>

            <label htmlFor="confirm-password">
              Confirm password
            </label>

            <div className={styles.inputGroup}>
              <LuLockKeyhole />
              <input
                id="confirm-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="new-password"
                placeholder="Repeat your password"
                value={form.confirm_password}
                minLength={12}
                maxLength={128}
                onChange={(e) => update('confirm_password', e.target.value)}
                disabled={!enabled || loading}
                required
              />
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
              disabled={!enabled || loading}
            >
              {loading ? (
                <>
                  <LuLoaderCircle className={styles.spinner} />
                  Creating account...
                </>
              ) : (
                <>
                  Create account
                  <LuArrowRight />
                </>
              )}
            </button>
          </form>
        )}

        <div className={extra.switchPage}>
          Already registered?
          <Link to="/login">Sign in</Link>
        </div>

        <div className={styles.securityNote}>
          <LuLockKeyhole />
          Secure account provisioning
        </div>
      </section>

      <footer className={styles.footer}>
        AEGIS-AI · Security Operations Platform
      </footer>
    </main>
  )
}
