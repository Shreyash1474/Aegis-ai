import { useState } from 'react'
import {
  LuShieldCheck,
  LuRefreshCw,
  LuCircleCheck,
  LuShieldAlert,
  LuLock,
  LuChevronLeft,
  LuChevronRight,
} from 'react-icons/lu'

import {
  AuditActionSchema,
  AuditOutcomeSchema,
  type AuditAction,
  type AuditOutcome,
} from '@/api/types/audit.types'

import {
  useAuditEvents,
  useAuditSummary,
  useAuditSuppression,
} from '@/api/hooks/useAudit'

import styles from './audit.module.scss'

const PAGE_SIZE = 25

const ACTION_LABELS: Record<AuditAction, string> = {
  'auth.login': 'Account login',
  'auth.logout': 'Session logout',
  'auth.register': 'Account registration',
  'auth.access_denied': 'Restricted access',
  'models.retrain': 'Model retraining',
  'incidents.analyze': 'AI investigation',
  'users.activate': 'Account activation',
  'users.deactivate': 'Account deactivation',
  'sources.create': 'Infrastructure connected',
  'sources.rotate': 'Integration key rotated',
  'sources.revoke': 'Integration revoked',
  'sources.delete': 'Infrastructure removed',
}

function formatReason(reason: string | null) {
  if (!reason) return '—'
  return reason.replaceAll('_', ' ')
}

export function Component(): React.ReactElement {
  const [hours, setHours] = useState(168)
  const [offset, setOffset] = useState(0)

  const [action, setAction] =
    useState<AuditAction | 'ALL'>('ALL')

  const [outcome, setOutcome] =
    useState<AuditOutcome | 'ALL'>('ALL')

  const summary = useAuditSummary(hours)
  const suppression = useAuditSuppression()

  const protection = suppression.isError
    ? undefined
    : suppression.data

  const protectionAvailable =
    protection?.available === true

  const suppressedTotal =
    protectionAvailable
      ? protection.total_suppressed ?? 0
      : 0

  const duplicatePercentage =
    protectionAvailable && suppressedTotal > 0
      ? ((protection.duplicates ?? 0) / suppressedTotal) * 100
      : 0

  const history = useAuditEvents({
    hours,
    limit: PAGE_SIZE,
    offset,
    ...(action !== 'ALL' && { action }),
    ...(outcome !== 'ALL' && { outcome }),
  })

  const metrics = summary.isError ? undefined : summary.data
  const events = history.isError ? [] : history.data?.events ?? []
  const total = history.isError ? 0 : history.data?.total ?? 0

  const refreshing =
    summary.isFetching ||
    history.isFetching ||
    suppression.isFetching

  const refresh = () => {
    void summary.refetch()
    void history.refetch()
    void suppression.refetch()
  }

  return (
    <div className={styles.page}>
      <section className={styles.hero}>
        <div className={styles.heroIcon}>
          <LuShieldCheck />
        </div>

        <div className={styles.heroText}>
          <span className={styles.eyebrow}>
            PLATFORM SECURITY
          </span>
          <h2>Security Audit Logs</h2>
          <p>
            Monitor authentication, access violations and
            administrative activity across AEGIS-AI.
          </p>
        </div>

        <button
          type="button"
          onClick={refresh}
          disabled={refreshing}
          className={styles.refreshButton}
        >
          <LuRefreshCw
            className={refreshing ? styles.spinning : ''}
          />
          {refreshing ? 'Refreshing...' : 'Refresh'}
        </button>
      </section>

      <section className={styles.metrics}>
        <article className={styles.metric}>
          <LuShieldCheck />
          <span>Total events</span>
          <strong>{metrics?.total ?? '—'}</strong>
        </article>

        <article className={`${styles.metric} ${styles.green}`}>
          <LuCircleCheck />
          <span>Successful operations</span>
          <strong>{metrics?.successful ?? '—'}</strong>
        </article>

        <article className={`${styles.metric} ${styles.red}`}>
          <LuShieldAlert />
          <span>Access violations</span>
          <strong>{metrics?.access_denied ?? '—'}</strong>
        </article>

        <article className={`${styles.metric} ${styles.amber}`}>
          <LuLock />
          <span>Failed logins</span>
          <strong>{metrics?.failed_logins ?? '—'}</strong>
        </article>
      </section>

      <section className={styles.panel}>
        <div className={styles.panelHeading}>
          <div>
            <h3>Audit Flood Protection</h3>
            <p>Security resource monitoring</p>
          </div>

          <span className={styles.protected}>
            <LuShieldCheck /> SUPPRESSION MONITOR
          </span>
        </div>

        <div className={styles.protectionBody}>
          <div className={styles.protectionMetrics}>
            <article className={styles.metric}>
              <LuShieldCheck />
              <span>Suppressed writes</span>
              <strong>
                {protectionAvailable
                  ? protection.total_suppressed
                  : '—'}
              </strong>
            </article>

            <article className={`${styles.metric} ${styles.red}`}>
              <LuShieldAlert />
              <span>Duplicate events</span>
              <strong>
                {protectionAvailable
                  ? protection.duplicates
                  : '—'}
              </strong>
            </article>

            <article className={`${styles.metric} ${styles.amber}`}>
              <LuLock />
              <span>Rate limited</span>
              <strong>
                {protectionAvailable
                  ? protection.rate_limited
                  : '—'}
              </strong>
            </article>
          </div>

          {suppression.isPending ? (
            <p className={styles.protectionNote} role="status">
              Loading suppression statistics...
            </p>
          ) : !protectionAvailable ? (
            <div className={styles.error} role="alert">
              Suppression monitoring is temporarily unavailable.
              Refresh to retry.
            </div>
          ) : suppressedTotal > 0 ? (
            <div
              className={styles.protectionBar}
              role="img"
              aria-label={`Duplicate suppressions: ${protection.duplicates}.
                Rate limited suppressions: ${protection.rate_limited}.`}
            >
              <div
                className={styles.duplicateSegment}
                style={{ width: `${duplicatePercentage}%` }}
              />
              <div
                className={styles.rateSegment}
                style={{ width: `${100 - duplicatePercentage}%` }}
              />
            </div>
          ) : (
            <p className={styles.protectionNote}>
              No suppression events recorded by Redis.
            </p>
          )}

          <p className={styles.protectionNote}>
            Cumulative Redis-confirmed counters. Independent of
            historical audit filters. Counters may reset after
            Redis data loss and do not include unrecorded failures.
          </p>
        </div>
      </section>

      {summary.isError && (
        <div role="alert" className={styles.error}>
          Unable to retrieve security statistics.
          Refresh to retry.
        </div>
      )}

      <section className={styles.panel}>
        <div className={styles.panelHeading}>
          <div>
            <h3>Security activity</h3>
            <p>Read-only administrator audit history</p>
          </div>
          <span className={styles.protected}>
            <LuLock /> RESTRICTED ACCESS
          </span>
        </div>

        <div className={styles.filters}>
          <label>
            Time range
            <select
              value={hours}
              onChange={(event) => {
                setHours(Number(event.target.value))
                setOffset(0)
              }}
            >
              <option value={1}>Last hour</option>
              <option value={24}>Last 24 hours</option>
              <option value={168}>Last 7 days</option>
              <option value={720}>Last 30 days</option>
              <option value={2160}>Last 90 days</option>
            </select>
          </label>

          <label>
            Action
            <select
              value={action}
              onChange={(event) => {
                setAction(event.target.value as AuditAction | 'ALL')
                setOffset(0)
              }}
            >
              <option value="ALL">All actions</option>
              {AuditActionSchema.options.map((item) => (
                <option key={item} value={item}>
                  {ACTION_LABELS[item]}
                </option>
              ))}
            </select>
          </label>

          <label>
            Outcome
            <select
              value={outcome}
              onChange={(event) => {
                setOutcome(event.target.value as AuditOutcome | 'ALL')
                setOffset(0)
              }}
            >
              <option value="ALL">All outcomes</option>
              {AuditOutcomeSchema.options.map((item) => (
                <option key={item} value={item}>
                  {item.toUpperCase()}
                </option>
              ))}
            </select>
          </label>
        </div>

        <div className={styles.tableWrapper}>
          <table className={styles.table}>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Action</th>
                <th>Outcome</th>
                <th>Actor ID</th>
                <th>Source IP</th>
                <th>Resource</th>
                <th>Reason</th>
              </tr>
            </thead>

            <tbody>
              {history.isError ? (
                <tr>
                  <td colSpan={7} className={styles.error}>
                    Unable to retrieve audit history.
                    Refresh to retry.
                  </td>
                </tr>
              ) : history.isPending ? (
                <tr>
                  <td colSpan={7} className={styles.empty}>
                    Loading security activity...
                  </td>
                </tr>
              ) : events.length === 0 ? (
                <tr>
                  <td colSpan={7} className={styles.empty}>
                    No events match the selected filters.
                  </td>
                </tr>
              ) : (
                events.map((event) => (
                  <tr key={event.id}>
                    <td className={styles.timestamp}>
                      {new Date(event.created_at).toLocaleString()}
                    </td>

                    <td>
                      <strong>{ACTION_LABELS[event.action]}</strong>
                      <small>{event.action}</small>
                    </td>

                    <td>
                      <span className={`${styles.badge} ${styles[event.outcome]}`}>
                        {event.outcome.toUpperCase()}
                      </span>
                    </td>

                    <td
                      className={styles.mono}
                      title={event.actor_id ?? 'No authenticated actor'}
                    >
                      {event.actor_id
                        ? `${event.actor_id.slice(0, 8)}…`
                        : 'Unauthenticated'}
                    </td>

                    <td className={styles.mono}>
                      {event.source_ip ?? '—'}
                    </td>

                    <td>
                      {event.resource_type ?? '—'}
                      {event.resource_id && (
                        <small
                          className={styles.mono}
                          title={event.resource_id}
                        >
                          {event.resource_id.slice(0, 12)}…
                        </small>
                      )}
                    </td>

                    <td>{formatReason(event.reason)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <footer className={styles.pagination}>
          <span>
            {history.isError || history.isPending
              ? 'History unavailable'
              : events.length === 0
                ? 'No matching records on this page'
                : `${offset + 1}–${offset + events.length} of ${total} events`}
          </span>

          <div>
            <button
              type="button"
              disabled={offset === 0 || history.isFetching}
              onClick={() =>
                setOffset(Math.max(0, offset - PAGE_SIZE))
              }
            >
              <LuChevronLeft /> Previous
            </button>

            <button
              type="button"
              disabled={
                history.isFetching ||
                history.isError ||
                offset + PAGE_SIZE >= total ||
                offset + PAGE_SIZE > 10000
              }
              onClick={() => setOffset(offset + PAGE_SIZE)}
            >
              Next <LuChevronRight />
            </button>
          </div>
        </footer>
      </section>

      <div className={styles.notice}>
        <LuShieldCheck />
        Audit records support security monitoring and
        accountability. Source IPs represent the address
        observed by the backend.
      </div>
    </div>
  )
}

Component.displayName = 'SecurityAuditPage'
