import { useMemo, useState } from 'react'
import type { ThreatEvent } from '@/api/types'
import { ThreatDetail } from '@/components/threat-detail'
import styles from './attack-graph.module.scss'

interface Props {
  threats: ThreatEvent[]
  onDemoInvestigate?: (threat: ThreatEvent) => void
}

interface Connection {
  id: string
  source: string
  target: string
  events: ThreatEvent[]
  severity: string
}

function riskColor(severity: string) {
  if (severity === 'HIGH') return '#ff334f'
  if (severity === 'MEDIUM') return '#f59e0b'
  return '#22c55e'
}

function topValues(values: string[]) {
  const counts = new Map<string, number>()

  for (const value of values) {
    counts.set(value, (counts.get(value) ?? 0) + 1)
  }

  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([value]) => value)
}

export function AttackGraph({
  threats,
  onDemoInvestigate,
}: Props) {
  const [selectedId, setSelectedId] =
    useState<string | null>(null)

  const [investigation, setInvestigation] =
    useState<ThreatEvent | null>(null)

  const graph = useMemo(() => {
    const sources = topValues(
      threats.map(t => t.source_ip)
    )

    const targets = topValues(
      threats.map(t => t.request_path)
    )

    const connections = new Map<string, Connection>()

    for (const threat of threats) {
      if (!sources.includes(threat.source_ip) ||
          !targets.includes(threat.request_path)) {
        continue
      }

      const id = JSON.stringify([
        threat.source_ip,
        threat.request_path
      ])

      const existing = connections.get(id)

      if (existing) {
        existing.events.push(threat)

        if (threat.severity === 'HIGH' ||
            (threat.severity === 'MEDIUM' &&
             existing.severity === 'LOW')) {
          existing.severity = threat.severity
        }
      } else {
        connections.set(id, {
          id,
          source: threat.source_ip,
          target: threat.request_path,
          events: [threat],
          severity: threat.severity,
        })
      }
    }

    return {
      sources,
      targets,
      connections: [...connections.values()],
    }
  }, [threats])

  const selected = graph.connections.find(
    connection => connection.id === selectedId
  )

  const position = (index: number, count: number) =>
    count === 1 ? 170 : 55 + index * 230 / (count - 1)

  const visibleEvents = graph.connections.reduce(
    (total, connection) =>
      total + connection.events.length, 0
  )

  return (
    <section className={styles.panel}>
      <div className={styles.header}>
        <div>
          <span className={styles.eyebrow}>
            ATTACK INTELLIGENCE
          </span>
          <h2>Attack Relationship Graph</h2>
        </div>
        <span className={styles.status}>
          {onDemoInvestigate ? 'SIMULATED DATA' : 'DATABASE LINKED'}
        </span>
      </div>

      <div className={styles.viewport}>
        <svg viewBox="0 0 480 340"
          aria-label="Source IP to requested endpoint relationships">

          <text x="90" y="22" className={styles.heading}>
            SOURCE IPs
          </text>

          <text x="390" y="22" className={styles.heading}>
            TARGET PATHS
          </text>

          {graph.connections.map(connection => {
            const y1 = position(
              graph.sources.indexOf(connection.source),
              graph.sources.length
            )

            const y2 = position(
              graph.targets.indexOf(connection.target),
              graph.targets.length
            )

            const path =
              `M90 ${y1} C210 ${y1},270 ${y2},390 ${y2}`

            const color = riskColor(connection.severity)

            return (
              <g key={connection.id}
                className={styles.connection}
                role="button"
                tabIndex={0}
                aria-label={`${connection.source} to ${connection.target}, ${connection.events.length} events`}
                onClick={() => setSelectedId(connection.id)}
                onKeyDown={event => {
                  if (event.key === 'Enter' ||
                      event.key === ' ') {
                    event.preventDefault()
                    setSelectedId(connection.id)
                  }
                }}>

                <title>
                  {connection.source} to {connection.target}
                  {' — '}{connection.events.length} events
                </title>

                <path d={path}
                  fill="none"
                  stroke="transparent"
                  strokeWidth="16" />

                <path d={path}
                  fill="none"
                  stroke={color}
                  strokeWidth={selectedId === connection.id
                    ? 4 : 1.5}
                  opacity={selectedId === connection.id
                    ? 1 : 0.65}
                  className={styles.edge} />
              </g>
            )
          })}

          {graph.sources.map((source, index) => {
            const y = position(index, graph.sources.length)

            return (
              <g key={source} pointerEvents="none">
                <circle cx="90" cy={y} r="17"
                  fill="#e11d48" opacity=".1" />
                <circle cx="90" cy={y} r="9"
                  fill="#30101c" stroke="#fb7185" />
                <circle cx="90" cy={y} r="3"
                  fill="#ff334f" />
                <text x="90" y={y + 23}
                  className={styles.nodeLabel}>
                  {source}
                </text>
              </g>
            )
          })}

          {graph.targets.map((target, index) => {
            const y = position(index, graph.targets.length)

            return (
              <g key={target} pointerEvents="none">
                <rect x="380" y={y - 10}
                  width="20" height="20" rx="4"
                  fill="#30101c" stroke="#fb7185" />
                <path
                  d={`M384 ${y-4}H396 M384 ${y}H396 M384 ${y+4}H396`}
                  stroke="#fb7185" />
                <text x="390" y={y + 24}
                  className={styles.nodeLabel}>
                  {target.length > 22
                    ? target.slice(0, 19) + '...'
                    : target}
                </text>
                <title>{target}</title>
              </g>
            )
          })}
        </svg>

        {graph.connections.length === 0 && (
          <p className={styles.empty}>
            No stored attack relationships available
          </p>
        )}
      </div>

      <div className={styles.relationships}>
        {graph.connections.map(connection => (
          <button
            key={connection.id}
            type="button"
            aria-pressed={selectedId === connection.id}
            onClick={() => setSelectedId(connection.id)}
          >
            <span style={{
              color: riskColor(connection.severity)
            }}>●</span>
            <span>{connection.source}</span>
            <span>→</span>
            <span>{connection.target}</span>
            <strong>{connection.events.length}</strong>
          </button>
        ))}
      </div>

      {selected && (
        <div className={styles.detail}>
          <div className={styles.detailHeader}>
            <span className={styles.eyebrow}>
              RELATIONSHIP INTELLIGENCE
            </span>
            <button type="button"
              onClick={() => setSelectedId(null)}>
              Close
            </button>
          </div>

          <strong>{selected.source}</strong>
          <code>{selected.target}</code>

          <span style={{
            color: riskColor(selected.severity)
          }}>
            {selected.severity} RISK
          </span>

          <span>
            {selected.events.length} related threat events
          </span>

          {selected.events.map(event => (
            <button
              key={event.id}
              type="button"
              className={styles.investigate}
              onClick={() => {
                if (onDemoInvestigate) {
                  onDemoInvestigate(event)
                } else {
                  setInvestigation(event)
                }
              }}
            >
              Investigate · {(event.threat_score * 100).toFixed(1)}/100
              <small>
                {new Date(event.created_at).toLocaleString()}
                {event.user_agent.startsWith(
                  'AEGIS-AI-SYNTHETIC-TEST'
                ) ? ' · Synthetic test' : ''}
              </small>
            </button>
          ))}
        </div>
      )}

      <ThreatDetail
        threat={onDemoInvestigate ? null : investigation}
        onClose={() => setInvestigation(null)}
      />

      <div className={styles.footer}>
        {graph.connections.length} relationships ·
        {' '}{visibleEvents} of {threats.length} loaded events
      </div>
    </section>
  )
}
