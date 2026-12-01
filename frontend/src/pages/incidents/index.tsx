import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  LuShieldAlert,
  LuRefreshCw,
  LuActivity,
  LuLayers,
  LuLock,
} from 'react-icons/lu'
import { useIncidents } from '@/api/hooks/useIncidents'
import type { Incident } from '@/api/types/incidents.types'
import { AnalystPanel } from './analyst-panel'
import styles from './incidents.module.scss'

const evidenceLabels = {
  synthetic: 'Test-tagged evidence',
  mixed: 'Mixed evidence',
  unverified: 'Unverified evidence',
}

function IncidentCard({
  incident,
  apiKey,
}: {
  incident: Incident
  apiKey: string
}) {
  return (
    <article className={styles.card}>
      <div className={styles.cardHeader}>
        <div>
          <span className={styles.muted}>INCIDENT</span>
          <h3>#{incident.incident_id.slice(0, 8)}</h3>
        </div>
        <span
          className={`${styles.badge} ${
            styles[incident.severity.toLowerCase()]
          }`}
        >
          {incident.severity}
        </span>
      </div>

      <div className={styles.evidenceBanner}>
        <strong>
          {evidenceLabels[incident.evidence_origin] ??
            'Unverified evidence'}
        </strong>
        <span>
          {incident.synthetic_event_count ?? 0} of{' '}
          {incident.event_count} events carry a simulation marker.
        </span>
        <small>
          Markers are not trusted proof of origin.
          Detection does not confirm successful exploitation.
        </small>
      </div>

      <div className={styles.riskSection}>
        <div className={styles.riskScore}>
          {incident.risk_score.toFixed(0)}
          <small>/100</small>
        </div>
        <div>
          <span className={styles.muted}>INCIDENT RISK SCORE</span>
          <div className={styles.riskTrack}>
            <div
              className={`${styles.riskFill} ${
                styles[incident.severity.toLowerCase()]
              }`}
              style={{
                width: `${Math.min(100, Math.max(0, incident.risk_score))}%`,
              }}
            />
          </div>
        </div>
      </div>

      <div className={styles.riskBreakdown}>
        <div>
          <span>Base risk</span>
          <strong>
            {incident.risk_breakdown.base_score ?? 0}
          </strong>
        </div>
        <div>
          <span>Frequency bonus</span>
          <strong>
            +{incident.risk_breakdown.frequency_bonus ?? 0}
          </strong>
        </div>
        <div>
          <span>Pattern diversity</span>
          <strong>
            +{incident.risk_breakdown.diversity_bonus ?? 0}
          </strong>
        </div>
      </div>

      <div className={styles.details}>
        <div>
          <span>Source IP</span>
          <strong>{incident.source_ip}</strong>
        </div>
        <div>
          <span>Correlated events</span>
          <strong>{incident.event_count}</strong>
        </div>
        <div>
          <span>First observed</span>
          <strong>
            {new Date(incident.first_seen).toLocaleString()}
          </strong>
        </div>
        <div>
          <span>Last observed</span>
          <strong>
            {new Date(incident.last_seen).toLocaleString()}
          </strong>
        </div>
      </div>

      <h4>Detected attack patterns</h4>
      <div className={styles.tags}>
        {incident.matched_rules.map((rule) => (
          <span className={styles.tag} key={rule}>
            {rule.replaceAll('_', ' ')}
          </span>
        ))}
      </div>

      <h4>Targeted resources</h4>
      <div className={styles.paths}>
        {incident.targeted_paths.map((path) => (
          <code key={path}>{path}</code>
        ))}
      </div>

      <h4>MITRE ATT&CK Intelligence</h4>

      {incident.mitre_attack.length === 0 && (
        <p className={styles.muted}>
          No candidate technique mapped.
        </p>
      )}

      {incident.mitre_attack.map((technique) => (
        <div
          className={styles.mitre}
          key={technique.technique_id}
        >
          <a
            href={`https://attack.mitre.org/techniques/${encodeURIComponent(technique.technique_id)}/`}
            target="_blank"
            rel="noopener noreferrer"
          >
            {technique.technique_id}
          </a>
          <strong>{technique.technique_name}</strong>
          <span className={styles.muted}>
            {technique.tactic} · {technique.confidence}
          </span>
        </div>
      ))}
      <AnalystPanel
        key={JSON.stringify([
          incident.incident_id,
          incident.event_ids,
          incident.risk_score,
          incident.evidence_origin,
          incident.synthetic_event_count,
        ])}
        incidentId={incident.incident_id}
        apiKey={apiKey}
      />
    </article>
  )
}

function IncidentDashboard({ apiKey }: { apiKey: string }) {
  const [severity, setSeverity] = useState('ALL')
  const [origin, setOrigin] = useState('ALL')
  const { data, isLoading, isError, isFetching, refetch } =
    useIncidents(apiKey)

  const incidents = data?.incidents ?? []

  const critical = incidents.filter(
    (item) => item.severity === 'CRITICAL',
  ).length

  const eventCount = incidents.reduce(
    (sum, item) => sum + item.event_count,
    0,
  )

  const filtered = incidents.filter(
    (item) =>
      (severity === 'ALL' || item.severity === severity) &&
      (origin === 'ALL' || item.evidence_origin === origin),
  )

  return (
    <>
      <div className={styles.stats}>
        <div className={styles.stat}>
          <LuLayers />
          <span>Total incidents</span>
          <strong>{data ? incidents.length : '—'}</strong>
        </div>
        <div className={styles.stat}>
          <LuShieldAlert />
          <span>Critical incidents</span>
          <strong className={styles.criticalText}>
            {data ? critical : '—'}
          </strong>
        </div>
        <div className={styles.stat}>
          <LuActivity />
          <span>Correlated events</span>
          <strong>{data ? eventCount : '—'}</strong>
        </div>
      </div>

      <div className={styles.toolbar}>
        <select
          aria-label="Filter incident severity"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          <option value="ALL">All severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>

        <select
          aria-label="Filter evidence origin"
          value={origin}
          onChange={(e) => setOrigin(e.target.value)}
        >
          <option value="ALL">All evidence origins</option>
          <option value="synthetic">Test-tagged evidence</option>
          <option value="mixed">Mixed evidence</option>
          <option value="unverified">Unverified evidence</option>
        </select>

        <button
          type="button"
          disabled={isFetching}
          onClick={() => void refetch()}
        >
          <LuRefreshCw />
          {isFetching ? 'Refreshing...' : 'Refresh incidents'}
        </button>
      </div>

      {data && (
        <p className={styles.muted}>
          {data.events_analyzed} events analyzed ·{' '}
          {data.correlation_window_minutes}-minute
          correlation window
        </p>
      )}

      {data?.truncated && (
        <p role="status" className={styles.warning}>
          Analysis is limited to the most recent events.
        </p>
      )}

      {isLoading && (
        <div className={styles.card}>
          Loading incident intelligence...
        </div>
      )}

      {isError && (
        <div role="alert" className={styles.warning}>
          Unable to retrieve incidents. Verify your application
          API key and backend connectivity.
        </div>
      )}

      {!isLoading && !isError && filtered.length === 0 && (
        <div className={styles.card}>
          No correlated incidents match your filters.
        </div>
      )}

      {!isError && (
        <div className={styles.incidentGrid}>
          {filtered.map((incident) => (
            <IncidentCard
              key={incident.incident_id}
              incident={incident}
              apiKey={apiKey}
            />
          ))}
        </div>
      )}
    </>
  )
}

export function Component(): React.ReactElement {
  const [draftKey, setDraftKey] = useState('')
  const [apiKey, setApiKey] = useState('')
  const queryClient = useQueryClient()

  function disconnect() {
    setApiKey('')
    void queryClient.cancelQueries({
      queryKey: ['incidents'],
    }).then(() => {
      queryClient.removeQueries({
        queryKey: ['incidents'],
      })
    })
  }

  return (
    <div className={styles.page}>
      <div className={styles.heading}>
        <div>
          <h2>Incident Intelligence</h2>
          <p>
            Correlated threats, risk scoring and MITRE ATT&CK
            intelligence.
          </p>
        </div>

        {apiKey && (
          <button type="button" onClick={disconnect}>
            Disconnect
          </button>
        )}
      </div>

      {!apiKey ? (
        <form
          className={styles.card}
          onSubmit={(e) => {
            e.preventDefault()
            setApiKey(draftKey.trim())
            setDraftKey('')
          }}
        >
          <LuLock size={24} />
          <h3>Connect to AEGIS-AI</h3>
          <p>
            Enter your application API key to access
            incident intelligence.
          </p>

          <label htmlFor="incident-api-key">
            Application API key
          </label>
          <input
            id="incident-api-key"
            type="password"
            autoComplete="off"
            value={draftKey}
            onChange={(e) => setDraftKey(e.target.value)}
            required
          />
          <button
            type="submit"
            disabled={!draftKey.trim()}
          >
            Connect securely
          </button>
          <small className={styles.muted}>
            Your key is not saved to browser storage.
          </small>
        </form>
      ) : (
        <IncidentDashboard apiKey={apiKey} />
      )}
    </div>
  )
}

Component.displayName = 'IncidentsPage'
