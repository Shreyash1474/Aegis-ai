import { useState } from 'react'
import { Link } from 'react-router-dom'
import {
  LuShieldCheck,
  LuPause,
  LuPlay,
  LuRotateCcw,
  LuArrowRight,
} from 'react-icons/lu'
import type { ThreatEvent } from '@/api/types'
import { StatCard, AlertFeed } from '@/components'
import { ThreatDetail } from '@/components/threat-detail'
import { ThreatGlobe } from '@/components/visualizations/threat-globe'
import { ThreatRadar } from '@/components/visualizations/threat-radar'
import { AttackGraph } from '@/components/visualizations/attack-graph'
import { AttackCategories } from '@/components/visualizations/attack-categories'
import { useDemoEngine } from './use-demo-engine'
import { DemoAnalyst } from './demo-analyst'
import styles from './demo.module.scss'

export function Component() {
  const {
    threats,
    alerts,
    globePoints,
    running,
    setRunning,
    reset,
  } = useDemoEngine()

  const [selected, setSelected] =
    useState<ThreatEvent | null>(null)

  const high = threats.filter(t => t.severity === 'HIGH').length
  const medium = threats.filter(t => t.severity === 'MEDIUM').length
  const locations = new Set(threats.map(t => t.geo.country)).size

  const counts = new Map<string, number>()

  for (const threat of threats) {
    for (const rule of threat.matched_rules ?? []) {
      counts.set(rule, (counts.get(rule) ?? 0) + 1)
    }
  }

  const categories = Array.from(
    counts,
    ([category, count]) => ({ category, count })
  )

  function investigateAlert(id: string) {
    setSelected(threats.find(threat => threat.id === id) ?? null)
  }

  return (
    <main className={styles.page}>
      <header className={styles.header}>
        <div className={styles.brand}>
          <LuShieldCheck />
          <div>
            <strong>AEGIS<span>-AI</span></strong>
            <small>SECURITY OPERATIONS PLATFORM</small>
          </div>
        </div>

        <div className={styles.navigation}>
          <span className={styles.demoBadge}>DEMO MODE</span>
          <Link to="/login">
            Sign in <LuArrowRight />
          </Link>
        </div>
      </header>

      <section className={styles.hero}>
        <div>
          <span className={styles.eyebrow}>
            INTERACTIVE SECURITY OPERATIONS CENTER
          </span>
          <h1>Explore AEGIS-AI</h1>
          <p>
            Experience threat intelligence, interactive
            visualizations and security investigations.
          </p>
        </div>

        <div className={styles.controls}>
          <button
            type="button"
            onClick={() => setRunning(!running)}
          >
            {running ? <LuPause /> : <LuPlay />}
            {running ? 'Pause simulation' : 'Resume simulation'}
          </button>

          <button
            type="button"
            onClick={() => {
              setSelected(null)
              reset()
            }}
          >
            <LuRotateCcw /> Reset
          </button>
        </div>
      </section>

      <div className={styles.notice}>
        <LuShieldCheck />
        <div>
          <strong>Isolated demonstration environment</strong>
          <p>
            All events, locations and risk scores are fictional.
            No real attacks, customer data or live AI requests
            are involved.
          </p>
        </div>
        <span>{running ? 'SIMULATION ACTIVE' : 'PAUSED'}</span>
      </div>

      <div className={styles.stats}>
        <StatCard label="Sample Threats" value={threats.length} />
        <StatCard label="High Risk" value={high} />
        <StatCard label="Medium Risk" value={medium} />
        <StatCard label="Sample Locations" value={locations} />
      </div>

      <div className={styles.intelligence}>
        <ThreatGlobe
          points={globePoints}
          totalEvents={threats.length}
          mappedEvents={globePoints.length}
        />

        <section className={styles.summary}>
          <span className={styles.eyebrow}>THREAT ANALYTICS</span>
          <h2>Severity Distribution</h2>

          <div className={styles.severity}>
            <span>HIGH RISK</span>
            <strong style={{ color: '#ff334f' }}>{high}</strong>
          </div>

          <div className={styles.severity}>
            <span>MEDIUM RISK</span>
            <strong style={{ color: '#f59e0b' }}>{medium}</strong>
          </div>

          <div className={styles.severity}>
            <span>LOW RISK</span>
            <strong style={{ color: '#22c55e' }}>
              {threats.length - high - medium}
            </strong>
          </div>

          <p>
            Select a globe marker, radar signal or attack
            relationship to explore fictional security events.
          </p>
        </section>
      </div>

      <div className={styles.tactical}>
        <ThreatRadar
          threats={threats}
          isConnected={running}
          onDemoInvestigate={setSelected}
        />

        <AttackGraph
          threats={threats}
          onDemoInvestigate={setSelected}
        />
      </div>

      <AttackCategories
        categories={categories}
        total={threats.length}
        timeRange="Demo session"
      />

      <AlertFeed
        alerts={alerts}
        isConnected={running}
        maxHeight="480px"
        onDemoInvestigate={investigateAlert}
      />

      <DemoAnalyst />

      <ThreatDetail
        threat={selected}
        onClose={() => setSelected(null)}
      />

      <footer className={styles.footer}>
        AEGIS-AI · Interactive Security Demonstration
        <Link to="/register">Create an account</Link>
      </footer>
    </main>
  )
}

Component.displayName = 'DemoPage'
