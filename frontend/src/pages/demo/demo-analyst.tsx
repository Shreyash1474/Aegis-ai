import { useState } from 'react'
import {
  LuBrainCircuit,
  LuFileDown,
  LuShieldCheck,
} from 'react-icons/lu'
import { DEMO_REPORT } from './demo-data'
import { downloadDemoReport } from './demo-report'
import styles from './demo-analyst.module.scss'

export function DemoAnalyst() {
  const [expanded, setExpanded] = useState(false)

  return (
    <section className={styles.panel}>
      <header className={styles.header}>
        <div className={styles.heading}>
          <LuBrainCircuit />
          <div>
            <small>SECURITY INVESTIGATION INTELLIGENCE</small>
            <h2>SOC Analyst</h2>
          </div>
        </div>
        <span className={styles.badge}>SAMPLE REPORT</span>
      </header>

      <p className={styles.description}>
        Explore an example security investigation,
        potential business impact and recommended
        defensive actions.
      </p>

      <div className={styles.notice}>
        <LuShieldCheck />
        This is a prewritten sample. No live AI request
        is made.
      </div>

      <div className={styles.actions}>
        <button
          type="button"
          aria-expanded={expanded}
          onClick={() => setExpanded(!expanded)}
        >
          <LuBrainCircuit />
          {expanded
            ? 'Hide investigation'
            : 'Explore sample investigation'}
        </button>

        {expanded && (
          <button
            type="button"
            onClick={downloadDemoReport}
          >
            <LuFileDown /> Export PDF report
          </button>
        )}
      </div>

      {expanded && (
        <div className={styles.report}>
          <section>
            <h3>Executive Summary</h3>
            <p>{DEMO_REPORT.executiveSummary}</p>
          </section>

          <section>
            <h3>Threat Assessment</h3>
            <p>{DEMO_REPORT.threatAssessment}</p>
          </section>

          <section>
            <h3>Potential Impact</h3>
            <p>{DEMO_REPORT.potentialImpact}</p>
          </section>

          <section>
            <h3>Confidence</h3>
            <p>{DEMO_REPORT.confidence}</p>
          </section>

          <section>
            <h3>Recommended Actions</h3>
            <ul>
              {DEMO_REPORT.recommendedActions.map(action => (
                <li key={action}>{action}</li>
              ))}
            </ul>
          </section>

          <section>
            <h3>Report Limitations</h3>
            <p>{DEMO_REPORT.limitations}</p>
          </section>
        </div>
      )}
    </section>
  )
}
