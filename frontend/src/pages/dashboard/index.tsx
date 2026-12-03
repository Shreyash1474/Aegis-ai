// ===================
// © AngelaMos | 2026
// index.tsx
//
// Dashboard page with stats overview, severity distribution,
// alert feed, and ranked lists
//
// Exports a lazy-loaded Component (displayName
// DashboardPage) that fetches useStats, useModelStatus, and
// useAlerts. Renders a stat row (threats detected, stored,
// high severity count, detection mode), a proportional
// SeverityBar with colored segments and a SeverityLegend,
// a live AlertFeed capped at 360px, and two RankedList
// panels for top source IPs and most attacked paths. Shows
// a WebSocket connection error banner when present. Connects
// to api/hooks/useStats, api/hooks/useModels,
// api/hooks/useAlerts, components/alert-feed,
// components/stat-card
// ===================

import { useEffect, useMemo } from 'react'
import { Link } from 'react-router-dom'
import { useAuthStore } from '@/core/auth/auth.store'
import { useAlerts, useModelStatus, useStats } from '@/api/hooks'
import { useThreats } from '@/api/hooks/useThreats'
import { AlertFeed, StatCard } from '@/components'
import { ThreatGlobe } from '@/components/visualizations/threat-globe'
import { ThreatRadar } from '@/components/visualizations/threat-radar'
import { AttackGraph } from '@/components/visualizations/attack-graph'
import { AttackCategories } from '@/components/visualizations/attack-categories'
import styles from './dashboard.module.scss'

function SeverityBar({
  high,
  medium,
  low,
}: {
  high: number
  medium: number
  low: number
}): React.ReactElement {
  const total = high + medium + low
  if (total === 0) {
    return <div className={styles.severityBarEmpty}>No threats detected</div>
  }

  return (
    <div className={styles.severityBar}>
      <div
        className={styles.severityHigh}
        style={{ width: `${(high / total) * 100}%` }}
      />
      <div
        className={styles.severityMedium}
        style={{ width: `${(medium / total) * 100}%` }}
      />
      <div
        className={styles.severityLow}
        style={{ width: `${(low / total) * 100}%` }}
      />
    </div>
  )
}

function SeverityLegend({
  high,
  medium,
  low,
}: {
  high: number
  medium: number
  low: number
}): React.ReactElement {
  return (
    <div className={styles.legend}>
      <span className={styles.legendItem}>
        <span className={`${styles.legendDot} ${styles.dotHigh}`} />
        High: {high}
      </span>
      <span className={styles.legendItem}>
        <span className={`${styles.legendDot} ${styles.dotMedium}`} />
        Medium: {medium}
      </span>
      <span className={styles.legendItem}>
        <span className={`${styles.legendDot} ${styles.dotLow}`} />
        Low: {low}
      </span>
    </div>
  )
}

function RankedList({
  title,
  items,
}: {
  title: string
  items: { label: string; count: number }[]
}): React.ReactElement {
  return (
    <div className={styles.rankedList}>
      <h3 className={styles.rankedTitle}>{title}</h3>
      {items.length === 0 ? (
        <span className={styles.emptyText}>None</span>
      ) : (
        <ol className={styles.rankedItems}>
          {items.map((item) => (
            <li key={item.label} className={styles.rankedItem}>
              <span className={styles.rankedLabel}>{item.label}</span>
              <span className={styles.rankedCount}>{item.count}</span>
            </li>
          ))}
        </ol>
      )}
    </div>
  )
}

export function Component(): React.ReactElement {
  const role = useAuthStore((state) => state.user?.role)
  const { data: stats, isLoading: statsLoading, isError: statsError } = useStats()
  const { data: modelStatus } = useModelStatus()
  const {
    alerts,
    isConnected,
    connectionError,
    connectionStatus,
  } = useAlerts()
  const {
    data: threatData,
    refetch: refetchThreats,
  } = useThreats({ limit: 100 })

  const {
    data: mappedThreatData,
    refetch: refetchMappedThreats,
    isError: mappedThreatError,
    isLoading: mappedThreatLoading,
  } = useThreats({ limit: 100, mapped_only: true })

  const latestAlertId = alerts[0]?.id

  useEffect(() => {
    if (!latestAlertId) return

    const timer = window.setTimeout(() => {
      void refetchThreats()
      void refetchMappedThreats()
    }, 750)

    return () => window.clearTimeout(timer)
  }, [latestAlertId, refetchThreats, refetchMappedThreats])

  const globePoints = useMemo(() => {
    return (mappedThreatData?.items ?? []).flatMap((threat) => {
      const { lat, lon } = threat.geo

      if (
        lat === null ||
        lon === null ||
        !Number.isFinite(lat) ||
        !Number.isFinite(lon) ||
        Math.abs(lat) > 90 ||
        Math.abs(lon) > 180
      ) {
        return []
      }

      return [{
        id: threat.id,
        lat,
        lon,
        severity: threat.severity,
        country: threat.geo.country,
        city: threat.geo.city,
        sourceIp: threat.source_ip,
        score: threat.threat_score,
        path: threat.request_path,
        synthetic: threat.user_agent.startsWith(
          'AEGIS-AI-SYNTHETIC-TEST'
        ),
      }]
    })
  }, [mappedThreatData])

  if (statsError) {
    return (
      <div className={styles.loading} role="alert">
        Unable to load workspace statistics.
        Please refresh or sign in again.
      </div>
    )
  }

  if (statsLoading || !stats) {
    return <div className={styles.loading}>Loading dashboard...</div>
  }

  const { severity_breakdown: sb } = stats

  return (
    <div className={styles.page}>
      {role === 'analyst' && (
        <section className={styles.intelligencePanel}>
          <span className={styles.panelEyebrow}>
            PRIVATE SECURITY WORKSPACE
          </span>
          <h2 className={styles.panelTitle}>
            Your infrastructure intelligence
          </h2>
          <p>
            Monitor security events from your registered
            infrastructure. Other accounts' evidence is
            excluded from this workspace.
          </p>
          <Link to="/sources" style={{ color: '#fb7185' }}>
            Connect or manage infrastructure
          </Link>
        </section>
      )}
      <div className={styles.statRow}>
        <StatCard label="Threats Detected" value={stats.threats_detected} />
        <StatCard label="Threats Stored" value={stats.threats_stored} />
        <StatCard
          label="High Severity"
          value={sb.high}
          sublabel={`of ${stats.threats_detected} total`}
        />
        <StatCard
          label="Detection Mode"
          value={modelStatus?.detection_mode ?? '...'}
          sublabel={modelStatus?.models_loaded ? 'Models loaded' : 'Rules only'}
        />
      </div>

      <div className={styles.intelligenceGrid}>
        <ThreatGlobe
          points={globePoints}
          totalEvents={threatData?.total}
          mappedEvents={mappedThreatData?.total}
          loading={mappedThreatLoading}
          queryError={mappedThreatError}
        />

        <section className={styles.intelligencePanel}>
          <span className={styles.panelEyebrow}>
            THREAT ANALYTICS
          </span>
          <h2 className={styles.panelTitle}>
            Severity Distribution
          </h2>

          <div className={styles.severityMetrics}>
            <div className={styles.highMetric}>
              <span>HIGH RISK</span>
              <strong>{sb.high}</strong>
            </div>
            <div className={styles.mediumMetric}>
              <span>MEDIUM RISK</span>
              <strong>{sb.medium}</strong>
            </div>
            <div className={styles.lowMetric}>
              <span>LOW RISK</span>
              <strong>{sb.low}</strong>
            </div>
          </div>

          <SeverityBar high={sb.high} medium={sb.medium} low={sb.low} />
          <SeverityLegend high={sb.high} medium={sb.medium} low={sb.low} />

          <div className={styles.monitorStatus}>
            <span
              className={isConnected
                ? styles.onlineDot
                : styles.offlineDot}
            />
            {{
              connected: 'Live alert stream connected',
              connecting: 'Connecting to alert stream...',
              reconnecting: 'Reconnecting to alert stream...',
              disconnected: 'Live alert stream disconnected',
            }[connectionStatus]}
          </div>
        </section>
      </div>

      <div className={styles.tacticalGrid}>
        <ThreatRadar
          threats={threatData?.items ?? []}
          isConnected={isConnected}
        />

        <AttackGraph
          threats={threatData?.items ?? []}
        />
      </div>

      <AttackCategories
        categories={stats.attack_categories}
        total={stats.threats_stored}
        timeRange={stats.time_range}
      />

      <div className={styles.bottomRow}>
        <AlertFeed
          alerts={alerts}
          isConnected={isConnected}
          connectionStatus={connectionStatus}
          maxHeight="480px"
        />

        <div className={styles.lists}>
          <RankedList
            title="Top Source IPs"
            items={stats.top_source_ips.map((ip) => ({
              label: ip.source_ip,
              count: ip.count,
            }))}
          />
          <RankedList
            title="Top Attacked Paths"
            items={stats.top_attacked_paths.map((p) => ({
              label: p.path,
              count: p.count,
            }))}
          />
        </div>
      </div>

      {connectionError && <div className={styles.wsError}>{connectionError}</div>}
    </div>
  )
}

Component.displayName = 'DashboardPage'
