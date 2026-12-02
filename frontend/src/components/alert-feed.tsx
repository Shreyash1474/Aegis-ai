// ===================
// © AngelaMos | 2026
// alert-feed.tsx
//
// Live WebSocket alert feed with auto-scroll and color-coded
// entries
//
// Renders a scrollable list of WebSocketAlert items with a
// connection status indicator dot (green connected, red
// disconnected). Each row displays formatted timestamp,
// source IP, HTTP method with color-coded SCSS class
// (GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS), request path,
// SeverityBadge, and threat score. Auto-scrolls to the top
// on new alerts via a useEffect keyed on alert count. Shows
// an empty-state message when no alerts are present.
// Connects to api/types/websocket.types,
// components/severity-badge, api/hooks/useAlerts,
// pages/dashboard
// ===================

import { useState } from 'react'
import { useThreat } from '@/api/hooks/useThreats'
import { ThreatDetail } from './threat-detail'
import type { WebSocketAlert } from '@/api/types'
import { LuActivity, LuShieldAlert } from 'react-icons/lu'
import styles from './alert-feed.module.scss'
import { SeverityBadge } from './severity-badge'

interface AlertFeedProps {
  alerts: WebSocketAlert[]
  isConnected: boolean
  connectionStatus?: string
  maxHeight?: string
  onDemoInvestigate?: (id: string) => void
}

const RULE_LABELS: Record<string, string> = {
  HTTP_DOS: 'HTTP Denial of Service',
  HTTP_DDOS: 'Distributed HTTP Flood',
  SQL_INJECTION: 'SQL Injection',
  XSS: 'Cross-Site Scripting',
  PATH_TRAVERSAL: 'Path Traversal',
  COMMAND_INJECTION: 'Command Injection',
  BRUTE_FORCE: 'Brute Force',
  CREDENTIAL_STUFFING: 'Credential Stuffing',
  SUSPICIOUS_BOT: 'Suspicious Bot Activity',
  RATE_ANOMALY: 'Request Rate Anomaly',
  HIGH_ERROR_RATE: 'High Error Rate',
}

function ruleLabel(rule: string) {
  return RULE_LABELS[rule] ?? rule.replaceAll('_', ' ')
}

export function AlertFeed({
  alerts,
  isConnected,
  connectionStatus,
  maxHeight,
  onDemoInvestigate,
}: AlertFeedProps): React.ReactElement {
  const [selectedId, setSelectedId] =
    useState<string | null>(null)

  const investigation = useThreat(onDemoInvestigate ? null : selectedId)

  const status = connectionStatus ??
    (isConnected ? 'connected' : 'disconnected')

  const statusLabel =
    onDemoInvestigate ? 'SIMULATED' :
    status === 'connected' ? 'LIVE' :
    status === 'connecting' ? 'CONNECTING' :
    status === 'reconnecting' ? 'RECONNECTING' :
    'OFFLINE'

  const highCount = alerts.filter(
    (alert) => alert.severity === 'HIGH',
  ).length

  return (
    <section className={styles.feed}>
      <header className={styles.header}>
        <div>
          <span className={styles.eyebrow}>
            {onDemoInvestigate ? 'SIMULATED THREAT INTELLIGENCE' : 'REAL-TIME THREAT INTELLIGENCE'}
          </span>
          <h3 className={styles.title}>
            <LuActivity /> {onDemoInvestigate ? 'Simulated Alerts' : 'Live Alerts'}
          </h3>
        </div>
        <span
          className={styles.connection}
          data-status={status}
          role="status"
        >
          <span className={styles.dot} />
          {statusLabel}
        </span>
      </header>

      <div className={styles.summary}>
        <span>Recent alerts: <strong>{alerts.length}</strong></span>
        <span>High risk: <strong>{highCount}</strong></span>
      </div>

      <div
        className={styles.list}
        style={maxHeight ? { maxHeight } : undefined}
      >
        {alerts.length === 0 ? (
          <div className={styles.empty}>
            <LuShieldAlert size={34} />
            <strong>
              {isConnected
                ? 'Monitoring for threats'
                : 'Awaiting live connection'}
            </strong>
            <span>
              New threat notifications will appear here.
            </span>
          </div>
        ) : alerts.map((alert, i) => {
          const severity =
            alert.severity === 'HIGH' ? 'HIGH' :
            alert.severity === 'MEDIUM' ? 'MEDIUM' :
            'LOW'

          const score = Math.round(
            Math.max(0, Math.min(1, alert.threat_score)) * 100,
          )

          return (
            <article
              key={alert.id ?? alert.timestamp + '-' + i}
              className={styles.alertCard}
              data-severity={severity}
            >
              <div className={styles.cardHeader}>
                <LuShieldAlert className={styles.alertIcon} />
                <strong>
                  {alert.matched_rules.length
                    ? ruleLabel(alert.matched_rules[0])
                    : 'Anomalous Request'}
                </strong>
                <SeverityBadge severity={severity} />
              </div>

              <div className={styles.metadata}>
                <span>{alert.source_ip}</span>
                <time dateTime={alert.timestamp}>
                  {new Date(alert.timestamp).toLocaleTimeString()}
                </time>
              </div>

              <div className={styles.request}>
                <strong>{alert.request_method}</strong>
                <span>{alert.request_path}</span>
              </div>

              <div className={styles.rules}>
                {alert.matched_rules.map((rule) => (
                  <span key={rule}>{ruleLabel(rule)}</span>
                ))}
              </div>

              <div className={styles.riskHeader}>
                <span>Threat score</span>
                <strong>{score}/100</strong>
              </div>

              <div
                className={styles.riskTrack}
                role="meter"
                aria-label="Threat score"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={score}
              >
                <div style={{ width: score + '%' }} />
              </div>

              <div className={styles.cardFooter}>
                {alert.test_tagged
                  ? 'Test-tagged activity'
                  : 'Unverified activity'}

                <button
                  type="button"
                  className={styles.investigate}
                  disabled={!alert.id}
                  onClick={() => {
                    if (onDemoInvestigate && alert.id) {
                      onDemoInvestigate(alert.id)
                    } else {
                      setSelectedId(alert.id ?? null)
                    }
                  }}
                >
                  Investigate
                </button>
              </div>
            </article>
          )
        })}
      </div>

      {!onDemoInvestigate && selectedId && !investigation.data && (
        <div className={styles.investigationStatus} role="status">
          <span>
            {investigation.isError
              ? 'Unable to retrieve stored threat details.'
              : 'Retrieving threat intelligence...'}
          </span>
          <button
            type="button"
            className={styles.investigate}
            onClick={() => setSelectedId(null)}
          >
            Cancel
          </button>
        </div>
      )}

      <ThreatDetail
        threat={!onDemoInvestigate && selectedId ? investigation.data ?? null : null}
        onClose={() => setSelectedId(null)}
      />

      <footer className={styles.footer}>
        {onDemoInvestigate
          ? 'Fictional alerts generated locally in your browser.'
          : 'Recent delivered notifications. Repeated flood alerts may be suppressed.'}
      </footer>
    </section>
  )
}
