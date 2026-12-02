import { useState } from 'react'
import { useThreat } from '@/api/hooks/useThreats'
import { ThreatDetail } from '@/components/threat-detail'
import type { ThreatEvent } from '@/api/types'
import styles from './threat-radar.module.scss'

interface Props {
  threats: ThreatEvent[]
  isConnected: boolean
  onDemoInvestigate?: (threat: ThreatEvent) => void
}

function severityColor(severity: string) {
  switch (severity.toUpperCase()) {
    case 'HIGH': return '#ff334f'
    case 'MEDIUM': return '#f59e0b'
    default: return '#22c55e'
  }
}

export function ThreatRadar({
  threats,
  isConnected,
  onDemoInvestigate,
}: Props) {
  const [selected, setSelected] =
    useState<ThreatEvent | null>(null)

  const [investigationId, setInvestigationId] =
    useState<string | null>(null)

  const {
    data: investigation,
    isFetching: investigationLoading,
    isError: investigationError,
    refetch: retryInvestigation,
  } = useThreat(onDemoInvestigate ? null : investigationId)

  const recent = Array.from(
    new Map(threats.map((threat) =>
      [threat.id, threat]
    )).values()
  ).slice(0, 30)

  return (
    <section className={styles.panel}>
      <div className={styles.header}>
        <div>
          <span className={styles.eyebrow}>
            TACTICAL INTELLIGENCE
          </span>
          <h2>Threat Activity Radar</h2>
        </div>

        <span className={isConnected
          ? styles.online
          : styles.offline}>
          {onDemoInvestigate ? '● SIMULATED' : isConnected ? '● LIVE' : '● OFFLINE'}
        </span>
      </div>

      <div className={styles.radar}>
        <svg viewBox="0 0 320 320"
          aria-label="Recent threat activity radar">

          <circle cx="160" cy="160" r="130"
            fill="#100b12" stroke="#7f1d36" />

          {[32, 64, 96, 130].map((radius) => (
            <circle key={radius}
              cx="160" cy="160" r={radius}
              fill="none" stroke="#542035" />
          ))}

          <g stroke="#542035" strokeWidth="0.7">
            <path d="M30 160H290 M160 30V290" />
            <path d="M68 68L252 252 M68 252L252 68" />
          </g>

          {isConnected && (
            <g className={styles.sweep}>
              <path
                d="M160 160 L160 30 A130 130 0 0 1 272.58 95 Z"
                fill="#e11d48" opacity="0.15"
              />
              <path d="M160 160L272.58 95"
                stroke="#fb7185" strokeWidth="1.5" />
            </g>
          )}

          {recent.map((alert, index) => {
            const angle = index * 2.399963
            const score = Math.max(
              0, Math.min(1, alert.threat_score)
            )
            const radius = 28 + (1 - score) * 96
            const x = 160 + Math.cos(angle) * radius
            const y = 160 + Math.sin(angle) * radius
            const color = severityColor(alert.severity)

            return (
              <g key={alert.id}
                className={styles.signal}
                role="button"
                tabIndex={0}
                aria-label={`${alert.source_ip} ${alert.severity}`}
                onClick={() => setSelected(alert)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' ||
                      event.key === ' ') {
                    event.preventDefault()
                    setSelected(alert)
                  }
                }}>
                <title>
                  {alert.source_ip} — {alert.severity}
                </title>
                <circle cx={x} cy={y} r="11"
                  fill={color} opacity="0.12" />
                <circle cx={x} cy={y} r="7"
                  fill="none" stroke={color}
                  className={styles.pulse} />
                <circle cx={x} cy={y} r="4"
                  fill={color} />
              </g>
            )
          })}

          <circle cx="160" cy="160" r="5"
            fill="#fb7185" />

          <g fill="#9299a8" fontSize="9"
            textAnchor="middle">
            <text x="160" y="18">000°</text>
            <text x="305" y="163">090°</text>
            <text x="160" y="309">180°</text>
            <text x="15" y="163">270°</text>
          </g>
        </svg>

        {recent.length === 0 && (
          <span className={styles.empty}>
            No stored threat signals available
          </span>
        )}
      </div>

      <div className={styles.metrics}>
        {['HIGH', 'MEDIUM', 'LOW'].map((severity) => (
          <div key={severity}>
            <strong style={{
              color: severityColor(severity)
            }}>
              {recent.filter((alert) =>
                alert.severity.toUpperCase() === severity
              ).length}
            </strong>
            <small>{severity}</small>
          </div>
        ))}
      </div>

      {selected && (
        <div className={styles.detail}>
          <button type="button"
            onClick={() => setSelected(null)}>
            Close
          </button>
          <span className={styles.eyebrow}>
            SIGNAL INTELLIGENCE
          </span>
          <strong>{selected.source_ip}</strong>
          <span style={{
            color: severityColor(selected.severity)
          }}>
            {selected.severity} RISK
          </span>
          <span>
            Score: {(selected.threat_score * 100).toFixed(1)}
            / 100
          </span>
          <code>{selected.request_path}</code>

          <button
            type="button"
            className={styles.investigateButton}
            disabled={!selected.id || investigationLoading}
            onClick={() => {
              if (onDemoInvestigate) {
                onDemoInvestigate(selected)
              } else {
                setInvestigationId(selected.id ?? null)
              }
            }}
          >
            {investigationLoading
              ? 'Loading investigation...'
              : 'Investigate Threat'}
          </button>

          <small>
            Detected: {new Date(selected.created_at).toLocaleString()}
          </small>

          {selected.user_agent.startsWith(
            'AEGIS-AI-SYNTHETIC-TEST'
          ) && (
            <small style={{ color: '#f59e0b' }}>
              Synthetic test event
            </small>
          )}
        </div>
      )}

      {investigationId && investigationError && (
        <div className={styles.detail}>
          <span>Unable to retrieve the stored threat.</span>
          <button
            type="button"
            onClick={() => void retryInvestigation()}
          >
            Retry investigation
          </button>
          <button
            type="button"
            onClick={() => setInvestigationId(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      <ThreatDetail
        threat={!onDemoInvestigate && investigationId ? investigation ?? null : null}
        onClose={() => setInvestigationId(null)}
      />

      <div className={styles.footer}>
        {recent.length} stored signals · Select a signal to investigate
      </div>
    </section>
  )
}
