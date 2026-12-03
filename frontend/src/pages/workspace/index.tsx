import {
  LuShieldCheck,
  LuGlobe,
  LuActivity,
  LuServer,
  LuScanSearch,
  LuLockKeyhole,
  LuArrowRight,
} from 'react-icons/lu'

import { Link, useNavigate } from 'react-router-dom'
import { useAuthStore } from '@/core/auth/auth.store'
import styles from './workspace.module.scss'

export function Component() {
  const user = useAuthStore((state) => state.user)
  const navigate = useNavigate()

  return (
    <div className={styles.page}>
      <section className={styles.hero}>
        <div className={styles.eyebrow}>
          <LuShieldCheck />
          PERSONAL SECURITY WORKSPACE
        </div>

        <h1>Welcome, {user?.username}</h1>

        <p>
          Monitor your infrastructure, investigate suspicious
          activity and manage your security intelligence from
          one protected workspace.
        </p>

        <span className={styles.badge}>
          <LuLockKeyhole />
          Restricted user workspace
        </span>
      </section>

      <div className={styles.metrics}>
        {[
          { label: 'Connected Sources', icon: LuServer },
          { label: 'Detected Threats', icon: LuShieldCheck },
          { label: 'Active Incidents', icon: LuActivity },
        ].map((item) => (
          <section className={styles.metric} key={item.label}>
            <item.icon />
            <span>{item.label}</span>
            <strong>—</strong>
            <small>Awaiting infrastructure setup</small>
          </section>
        ))}
      </div>

      <section className={styles.connect}>
        <div className={styles.connectIcon}>
          <LuGlobe />
        </div>

        <div className={styles.eyebrow}>
          INFRASTRUCTURE MONITORING
        </div>

        <h2>Connect your first website</h2>

        <p>
          Connect an authorized website or server to begin
          monitoring its access logs and detecting suspicious
          activity.
        </p>

        <div className={styles.steps}>
          <span>01 · Register your infrastructure</span>
          <span>02 · Configure the secure connector</span>
          <span>03 · Receive security intelligence</span>
        </div>

        <button
          type="button"
          onClick={() => navigate('/sources')}
        >
          <LuServer />
          Connect infrastructure
        </button>

        <small>
          Register your server and configure its secure log connector.
        </small>
      </section>

      <section className={styles.tool}>
        <LuScanSearch />

        <div>
          <h3>Phishing Intelligence</h3>
          <p>Inspect suspicious URLs using offline risk analysis.</p>
        </div>

        <Link to="/phishing">
          Open analyzer <LuArrowRight />
        </Link>
      </section>
    </div>
  )
}
